package io.github.ziccardi.signbird.documents;

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.DSSException;
import java.util.Base64;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
final class DigestTimestamps {
    private static final int REQUESTS_PER_MINUTE = 30;

    private final JdbcTemplate db;
    private final Cades cades;

    DigestTimestamps(JdbcTemplate db, Cades cades) {
        this.db = db;
        this.cades = cades;
    }

    byte[] create(Jobs.Owner owner, String encodedDigest, String hashAlgorithm) {
        var algorithm = switch (hashAlgorithm == null ? "" : hashAlgorithm) {
            case "SHA-256" -> DigestAlgorithm.SHA256;
            case "SHA-512" -> DigestAlgorithm.SHA512;
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported hash algorithm");
        };
        byte[] digest;
        try {
            digest = Base64.getDecoder().decode(encodedDigest == null ? "" : encodedDigest);
        } catch (IllegalArgumentException error) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid Base64 digest");
        }
        int expectedBytes = algorithm == DigestAlgorithm.SHA256 ? 32 : 64;
        if (digest.length != expectedBytes || !Base64.getEncoder().encodeToString(digest).equals(encodedDigest)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid Base64 digest or digest length");
        }
        if (!cades.supports(Cades.Profile.CADES_T)) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Timestamp authority is not configured");
        }
        int reserved = db.update("""
                INSERT INTO digest_timestamp_limits (issuer, subject, window_start, requests)
                VALUES (?, ?, date_trunc('minute', statement_timestamp()), 1)
                ON CONFLICT (issuer, subject) DO UPDATE SET
                    window_start = GREATEST(digest_timestamp_limits.window_start, EXCLUDED.window_start),
                    requests = CASE WHEN digest_timestamp_limits.window_start < EXCLUDED.window_start
                        THEN 1 ELSE digest_timestamp_limits.requests + 1 END
                WHERE digest_timestamp_limits.window_start < EXCLUDED.window_start
                    OR digest_timestamp_limits.requests < ?
                """, owner.issuer(), owner.subject(), REQUESTS_PER_MINUTE);
        if (reserved == 0) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Timestamp request limit reached");
        }
        try {
            return cades.timestampDigest(algorithm, digest);
        } catch (DSSException error) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Timestamp authority request failed", error);
        }
    }
}
