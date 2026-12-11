package io.github.ziccardi.signbird.documents;

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.model.DSSException;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.SecureRandomNonceSource;
import eu.europa.esig.dss.service.http.commons.TimestampDataLoader;
import eu.europa.esig.dss.service.tsp.OnlineTSPSource;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.tsp.TSPException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
final class Cades {
    private final CAdESService service = new CAdESService(new CommonCertificateVerifier());

    enum Profile { CADES_BES, CADES_T }
    record Prepared(Instant signingTime, String digest, byte[] contentToken) {}

    private final Supplier<String> activeTsaUrl;
    private final ConcurrentHashMap<String, OnlineTSPSource> sources = new ConcurrentHashMap<>();

    @Autowired
    Cades(TsaSettings settings) {
        this(settings::activeUrl);
    }

    Cades(Supplier<String> activeTsaUrl) {
        this.activeTsaUrl = activeTsaUrl;
        service.setTspSource(this::requestTimestamp);
    }

    private static OnlineTSPSource timestampSource(String url) {
        var loader = new TimestampDataLoader();
        loader.setTimeoutConnection(5000);
        loader.setTimeoutConnectionRequest(5000);
        loader.setTimeoutResponse(10000);
        loader.setTimeoutSocket(10000);
        loader.setRedirectsEnabled(false);
        var source = new OnlineTSPSource(url);
        source.setDataLoader(loader);
        source.setNonceSource(new SecureRandomNonceSource());
        return source;
    }

    boolean supports(Profile profile) {
        return profile == Profile.CADES_BES || !activeTsaUrl.get().isEmpty();
    }

    byte[] timestampDigest(DigestAlgorithm algorithm, byte[] digest) {
        return requestTimestamp(algorithm, digest).getBytes();
    }

    private TimestampBinary requestTimestamp(DigestAlgorithm algorithm, byte[] digest) {
        String url = activeTsaUrl.get();
        if (url.isEmpty()) throw new DSSException("Timestamp authority is not configured");
        return sources.computeIfAbsent(url, Cades::timestampSource).getTimeStampResponse(algorithm, digest);
    }

    private CAdESSignatureParameters parameters(String certificate, String chain, Instant signingTime)
            throws GeneralSecurityException {
        var factory = CertificateFactory.getInstance("X.509");
        var leaf = (X509Certificate) factory.generateCertificate(
                new ByteArrayInputStream(certificate.getBytes(StandardCharsets.US_ASCII)));
        var tokens = new ArrayList<CertificateToken>();
        var signer = new CertificateToken(leaf);
        tokens.add(signer);
        if (!chain.isBlank()) {
            for (var item : factory.generateCertificates(new ByteArrayInputStream(chain.getBytes(StandardCharsets.US_ASCII)))) {
                if (!leaf.equals(item)) tokens.add(new CertificateToken((X509Certificate) item));
            }
        }
        var parameters = new CAdESSignatureParameters();
        parameters.setSignatureLevel(SignatureLevel.CAdES_BASELINE_B);
        parameters.setSignaturePackaging(SignaturePackaging.ENVELOPING);
        parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        parameters.setSigningCertificate(signer);
        parameters.setCertificateChain(tokens);
        parameters.bLevel().setSigningDate(Date.from(signingTime));
        return parameters;
    }

    Prepared prepare(Path source, String certificate, String chain, Instant createdAt, boolean contentTimestamp)
            throws GeneralSecurityException {
        var document = new FileDocument(source.toFile());
        var parameters = parameters(certificate, chain, createdAt);
        byte[] contentToken = null;
        Instant signingTime = createdAt;
        if (contentTimestamp) {
            if (!supports(Profile.CADES_T)) throw new GeneralSecurityException("Timestamp authority is not configured");
            parameters.getContentTimestampParameters().setDigestAlgorithm(DigestAlgorithm.SHA256);
            var timestamp = service.getContentTimestamp(document, parameters);
            contentToken = timestamp.getEncoded();
            signingTime = Instant.now().truncatedTo(ChronoUnit.SECONDS);
            parameters.bLevel().setSigningDate(Date.from(signingTime));
            parameters.setContentTimestamps(List.of(timestamp));
        }
        return new Prepared(signingTime, digest(service.getDataToSign(document, parameters).getBytes()), contentToken);
    }

    void assemble(Path source, Path target, String certificate, String chain, Prepared prepared,
                  String signature, Profile profile) throws GeneralSecurityException, IOException {
        if (!supports(profile)) throw new GeneralSecurityException("Timestamp authority is not configured");
        var parameters = parameters(certificate, chain, prepared.signingTime());
        if (prepared.contentToken() != null) {
            try {
                parameters.setContentTimestamps(List.of(new TimestampToken(prepared.contentToken(), TimestampType.CONTENT_TIMESTAMP)));
            } catch (TSPException | CMSException error) {
                throw new GeneralSecurityException("Invalid stored content timestamp", error);
            }
        }
        var document = new FileDocument(source.toFile());
        var signedAttributes = service.getDataToSign(document, parameters).getBytes();
        if (!prepared.digest().equals(digest(signedAttributes))) {
            throw new GeneralSecurityException("Prepared document digest changed");
        }
        var signatureBytes = Base64.getDecoder().decode(signature);
        var publicKey = parameters.getSigningCertificate().getCertificate().getPublicKey();
        var verifier = Signature.getInstance("SHA256with" + ("EC".equals(publicKey.getAlgorithm()) ? "ECDSA" : "RSA"));
        verifier.initVerify(publicKey);
        verifier.update(signedAttributes);
        if (!verifier.verify(signatureBytes)) {
            throw new GeneralSecurityException("External signature does not match the approved digest");
        }
        var value = new SignatureValue(parameters.getSignatureAlgorithm(), signatureBytes);
        var signed = service.signDocument(document, parameters, value);
        if (profile == Profile.CADES_T) {
            var timestamp = new CAdESSignatureParameters();
            timestamp.setSignatureLevel(SignatureLevel.CAdES_BASELINE_T);
            timestamp.getSignatureTimestampParameters().setDigestAlgorithm(DigestAlgorithm.SHA256);
            signed = service.extendDocument(signed, timestamp);
        }
        signed.save(target.toString());
    }

    private String digest(byte[] bytes) throws GeneralSecurityException {
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}
