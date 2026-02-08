package mujina.saml;

import org.apache.commons.io.IOUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;

/**
 * KeyStore utility for managing SAML signing credentials
 * Updated for Java 25 compatibility
 */
public class KeyStoreLocator {

    private static final CertificateFactory CERTIFICATE_FACTORY;

    static {
        try {
            CERTIFICATE_FACTORY = CertificateFactory.getInstance("X.509");
        } catch (CertificateException e) {
            throw new RuntimeException("Failed to initialize X.509 certificate factory", e);
        }
    }

    public static KeyStore createKeyStore(String pemPassPhrase) {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12"); // Using PKCS12 instead of deprecated JKS
            keyStore.load(null, pemPassPhrase.toCharArray());
            return keyStore;
        } catch (Exception e) {
            throw new RuntimeException("Failed to create keystore", e);
        }
    }

    /**
     * Add a private key to the keystore
     * @param keyStore The keystore to add the key to
     * @param alias The alias for the key
     * @param privateKey Base64 encoded PKCS#8 DER format private key
     * @param certificate Base64 encoded X.509 certificate
     * @param password Keystore password
     */
    public static void addPrivateKey(KeyStore keyStore, String alias, String privateKey,
                                     String certificate, String password)
            throws IOException, NoSuchAlgorithmException, InvalidKeySpecException,
            KeyStoreException, CertificateException {

        String wrappedCert = wrapCert(certificate);
        byte[] decodedKey = Base64.getDecoder().decode(privateKey.getBytes(StandardCharsets.UTF_8));

        char[] passwordChars = password.toCharArray();
        Certificate cert = CERTIFICATE_FACTORY.generateCertificate(
                new ByteArrayInputStream(wrappedCert.getBytes(StandardCharsets.UTF_8)));

        ArrayList<Certificate> certs = new ArrayList<>();
        certs.add(cert);

        byte[] privKeyBytes = IOUtils.toByteArray(new ByteArrayInputStream(decodedKey));

        KeySpec ks = new PKCS8EncodedKeySpec(privKeyBytes);
        RSAPrivateKey privKey = (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(ks);

        keyStore.setKeyEntry(alias, privKey, passwordChars, certs.toArray(new Certificate[0]));
    }

    private static String wrapCert(String certificate) {
        return "-----BEGIN CERTIFICATE-----\n" + certificate + "\n-----END CERTIFICATE-----";
    }
}