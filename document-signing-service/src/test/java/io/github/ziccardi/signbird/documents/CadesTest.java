package io.github.ziccardi.signbird.documents;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

final class CadesTest {
    @TempDir Path directory;

    @ParameterizedTest
    @ValueSource(strings = { "RSA", "EC" })
    void embedsOriginalAndVerifiesExternalSignature(String keyType) throws Exception {
        verifyProfile(keyType, new Cades(() -> ""), Cades.Profile.CADES_BES, null, false);
    }

    @Test
    void embedsAnRfc3161TimestampOverTheSignatureValue() throws Exception {
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var key = keyGenerator.generateKeyPair();
        var now = Instant.now();
        var subject = new X500Name("CN=Test TSA");
        var builder = new JcaX509v3CertificateBuilder(subject, BigInteger.ONE, Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(3600)), subject, key.getPublic());
        builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        var signer = new JcaContentSignerBuilder("SHA256withRSA").build(key.getPrivate());
        var certificate = builder.build(signer);
        var digests = new JcaDigestCalculatorProviderBuilder().build();
        var tokenGenerator = new TimeStampTokenGenerator(new JcaSignerInfoGeneratorBuilder(digests).build(signer, certificate),
                digests.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)), new ASN1ObjectIdentifier("2.25.42"));
        tokenGenerator.addCertificates(new org.bouncycastle.cert.jcajce.JcaCertStore(List.of(certificate)));
        var responses = new TimeStampResponseGenerator(tokenGenerator, Set.of(TSPAlgorithms.SHA256));
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tsa", exchange -> {
            try (exchange) {
                var request = new TimeStampRequest(exchange.getRequestBody().readAllBytes());
                byte[] result = responses.generateGrantedResponse(request, BigInteger.TWO, new Date()).getEncoded();
                exchange.getResponseHeaders().set("Content-Type", "application/timestamp-reply");
                exchange.sendResponseHeaders(200, result.length);
                exchange.getResponseBody().write(result);
            } catch (TSPException error) {
                throw new IOException(error);
            }
        });
        server.start();
        try {
            var cades = new Cades(() -> "http://127.0.0.1:" + server.getAddress().getPort() + "/tsa");
            verifyProfile("RSA", cades, Cades.Profile.CADES_T, certificate, false);
            verifyProfile("RSA", cades, Cades.Profile.CADES_T, certificate, true);
        } finally {
            server.stop(0);
        }
    }

    private void verifyProfile(String keyType, Cades cades, Cades.Profile profile, X509CertificateHolder tsa,
                               boolean contentTimestamp) throws Exception {
        var keyGenerator = KeyPairGenerator.getInstance(keyType);
        if ("RSA".equals(keyType)) keyGenerator.initialize(2048);
        else keyGenerator.initialize(new ECGenParameterSpec("secp521r1"));
        var key = keyGenerator.generateKeyPair();
        String algorithm = "RSA".equals(keyType) ? "RSA" : "ECDSA";
        var issuer = new X500Name("CN=SignBird Test");
        var now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(issuer, BigInteger.ONE, Date.from(now.minusSeconds(60)),
                Date.from(now.plusSeconds(3600)), issuer, key.getPublic());
        var certificate = builder.build(new JcaContentSignerBuilder("SHA256with" + algorithm).build(key.getPrivate()));
        var pem = "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(certificate.getEncoded())
                + "\n-----END CERTIFICATE-----";
        var content = new byte[] { 0, 1, 2, (byte) 255, 10, 13 };
        var original = Files.write(directory.resolve("data"), content);
        var signed = directory.resolve("data.p7m");
        String chain = "EC".equals(keyType) ? "" : pem;
        var prepared = cades.prepare(original, pem, chain, now, contentTimestamp);

        var signer = Signature.getInstance("NONEwith" + algorithm);
        signer.initSign(key.getPrivate());
        var digestBytes = Base64.getDecoder().decode(prepared.digest());
        if ("RSA".equals(keyType)) {
            var sha256 = new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                    org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256,
                    org.bouncycastle.asn1.DERNull.INSTANCE);
            signer.update(new org.bouncycastle.asn1.x509.DigestInfo(sha256, digestBytes).getEncoded());
        } else {
            signer.update(digestBytes);
        }
        String signature = Base64.getEncoder().encodeToString(signer.sign());
        cades.assemble(original, signed, pem, chain, prepared, signature, profile);
        var result = new CMSSignedData(Files.readAllBytes(signed));
        assertArrayEquals(content, (byte[]) result.getSignedContent().getContent());
        var signerInfo = result.getSignerInfos().getSigners().iterator().next();
        assertTrue(signerInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().build(certificate)));

        var contentAttribute = signerInfo.getSignedAttributes().get(PKCSObjectIdentifiers.id_aa_ets_contentTimestamp);
        if (contentTimestamp) {
            var token = new TimeStampToken(new CMSSignedData(contentAttribute.getAttrValues().getObjectAt(0).toASN1Primitive().getEncoded()));
            token.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tsa));
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(content), token.getTimeStampInfo().getMessageImprintDigest());
            assertArrayEquals(prepared.contentToken(), token.getEncoded());
        } else {
            assertNull(contentAttribute);
        }
        if (profile == Cades.Profile.CADES_T) {
            var attribute = signerInfo.getUnsignedAttributes().get(PKCSObjectIdentifiers.id_aa_signatureTimeStampToken);
            var timestamp = new TimeStampToken(new CMSSignedData(attribute.getAttrValues().getObjectAt(0).toASN1Primitive().getEncoded()));
            timestamp.validate(new JcaSimpleSignerInfoVerifierBuilder().build(tsa));
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(signerInfo.getSignature()),
                    timestamp.getTimeStampInfo().getMessageImprintDigest());
        } else {
            assertNull(signerInfo.getUnsignedAttributes());
            assertThrows(GeneralSecurityException.class,
                    () -> cades.assemble(original, signed, pem, chain, prepared, signature, Cades.Profile.CADES_T));
        }

        Files.write(original, new byte[] { 7 });
        assertThrows(GeneralSecurityException.class,
                () -> cades.assemble(original, signed, pem, chain, prepared, signature, profile));
    }
}
