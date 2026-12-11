package io.github.ziccardi.signbird.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

final class DigestTimestampsTest {
    private final Jobs.Owner owner = new Jobs.Owner("issuer", "subject");
    private final String digest = Base64.getEncoder().encodeToString(new byte[32]);
    private final JdbcTemplate db = mock(JdbcTemplate.class);

    @Test
    void rejectsInvalidDigestBeforeReservingQuota() {
        var timestamps = new DigestTimestamps(db, new Cades(() -> ""));
        var error = assertThrows(ResponseStatusException.class,
                () -> timestamps.create(owner, digest, "SHA-512"));
        assertEquals(HttpStatus.BAD_REQUEST, error.getStatusCode());
        verifyNoInteractions(db);
    }

    @Test
    void rejectsRequestsWhenTheAuthorityIsUnconfigured() {
        var timestamps = new DigestTimestamps(db, new Cades(() -> ""));
        var error = assertThrows(ResponseStatusException.class,
                () -> timestamps.create(owner, digest, "SHA-256"));
        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, error.getStatusCode());
        verifyNoInteractions(db);
    }

    @Test
    void rejectsRequestsWhenTheSharedQuotaIsExhausted() {
        when(db.update(anyString(), eq(owner.issuer()), eq(owner.subject()), eq(30))).thenReturn(0);
        // No server is needed because an exhausted quota stops the request before it reaches the TSA.
        var timestamps = new DigestTimestamps(db, new Cades(() -> "http://127.0.0.1:1/tsa"));
        var error = assertThrows(ResponseStatusException.class,
                () -> timestamps.create(owner, digest, "SHA-256"));
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, error.getStatusCode());
    }
}
