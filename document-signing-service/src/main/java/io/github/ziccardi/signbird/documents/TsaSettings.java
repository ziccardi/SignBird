package io.github.ziccardi.signbird.documents;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
final class TsaSettings {
    record View(String url, String defaultUrl, List<String> allowedUrls) {}

    private final JdbcTemplate db;
    private final String defaultUrl;
    private final List<String> allowedUrls;

    TsaSettings(JdbcTemplate db, @Value("${SIGNBIRD_TSA_URL:}") String defaultUrl,
                @Value("${SIGNBIRD_TSA_ALLOWED_URLS:}") String allowedUrls) {
        this.db = db;
        this.defaultUrl = validate(defaultUrl.strip());
        var endpoints = new ArrayList<String>();
        if (!this.defaultUrl.isEmpty()) endpoints.add(this.defaultUrl);
        for (String endpoint : allowedUrls.strip().split("\\s+")) {
            if (!endpoint.isEmpty()) endpoints.add(validate(endpoint));
        }
        this.allowedUrls = endpoints.stream().distinct().toList();
    }

    private static String validate(String url) {
        if (url.isEmpty()) return url;
        var uri = URI.create(url);
        if (!("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                || uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null) {
            throw new IllegalArgumentException("Invalid TSA URL");
        }
        return url;
    }

    String activeUrl() {
        var override = db.queryForList("SELECT url FROM tsa_settings WHERE singleton = true", String.class);
        return override.stream().filter(allowedUrls::contains).findFirst().orElse(defaultUrl);
    }

    View view() {
        return new View(activeUrl(), defaultUrl, allowedUrls);
    }

    View update(String url) {
        if (url == null || !url.isEmpty() && !allowedUrls.contains(url)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "TSA URL is not authorized by the deployment");
        }
        if (url.isEmpty()) {
            db.update("DELETE FROM tsa_settings WHERE singleton = true");
        } else {
            db.update("""
                    INSERT INTO tsa_settings (singleton, url) VALUES (true, ?)
                    ON CONFLICT (singleton) DO UPDATE SET url = EXCLUDED.url
                    """, url);
        }
        return view();
    }
}
