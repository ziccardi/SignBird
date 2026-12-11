package io.github.ziccardi.signbird.documents;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

final class TsaSettingsTest {
    private static final String DEFAULT = "https://tsa.example.test/timestamp";
    private static final String ALTERNATE = "https://backup.example.test/timestamp";
    private final JdbcTemplate db = mock(JdbcTemplate.class);
    private final TsaSettings settings = new TsaSettings(db, DEFAULT, ALTERNATE);

    @Test
    void refusesAnEndpointOutsideTheDeploymentAllowlist() {
        var error = assertThrows(ResponseStatusException.class,
                () -> settings.update("http://127.0.0.1:8083/healthz"));
        assertEquals(HttpStatus.BAD_REQUEST, error.getStatusCode());
        verifyNoInteractions(db);
    }

    @Test
    void usesTheDefaultIfTheSavedEndpointIsNoLongerAllowed() {
        when(db.queryForList("SELECT url FROM tsa_settings WHERE singleton = true", String.class))
                .thenReturn(List.of(ALTERNATE), List.of("https://retired.example.test/timestamp"));
        assertEquals(ALTERNATE, settings.activeUrl());
        assertEquals(DEFAULT, settings.activeUrl());
    }
}
