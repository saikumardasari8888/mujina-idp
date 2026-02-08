package mujina.idp;

import org.opensaml.security.credential.Credential;
import org.opensaml.security.credential.CredentialSupport;
import org.opensaml.security.x509.BasicX509Credential;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.UnrecoverableKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * KeyManager implementation for OpenSAML 5.x.
 * Replaces the old JKSKeyManager from spring-security-saml.
 *
 * This class manages cryptographic credentials stored in a Java KeyStore.
 * It provides methods to retrieve credentials for signing and encryption operations.
 *
 * Compatible with OpenSAML 5.1.2 and later.
 */
public class KeyManager {

    private static final Logger LOG = LoggerFactory.getLogger(KeyManager.class);

    private final KeyStore keyStore;
    private final Map<String, String> passwords;
    private final String defaultCredentialName;
    private final Map<String, Credential> credentialCache;

    /**
     * Creates a new KeyManager.
     *
     * @param keyStore The KeyStore containing the credentials
     * @param passwords Map of alias to password for each key entry
     * @param defaultCredentialName The alias of the default credential to use
     */
    public KeyManager(KeyStore keyStore, Map<String, String> passwords, String defaultCredentialName) {
        if (keyStore == null) {
            throw new IllegalArgumentException("KeyStore cannot be null");
        }
        if (passwords == null || passwords.isEmpty()) {
            throw new IllegalArgumentException("Passwords map cannot be null or empty");
        }
        if (defaultCredentialName == null || defaultCredentialName.isEmpty()) {
            throw new IllegalArgumentException("Default credential name cannot be null or empty");
        }

        this.keyStore = keyStore;
        this.passwords = new HashMap<>(passwords);
        this.defaultCredentialName = defaultCredentialName;
        this.credentialCache = new HashMap<>();

        // Validate that default credential exists
        try {
            if (!keyStore.containsAlias(defaultCredentialName)) {
                throw new IllegalArgumentException(
                        "KeyStore does not contain the default credential alias: " + defaultCredentialName);
            }
        } catch (KeyStoreException e) {
            throw new RuntimeException("Error validating default credential", e);
        }

        LOG.info("KeyManager initialized with default credential: {}", defaultCredentialName);
    }

    /**
     * Gets the default credential.
     * This is the main method used for signing operations.
     *
     * @return The default credential
     * @throws RuntimeException if credential cannot be retrieved
     */
    public Credential getDefaultCredential() {
        return getCredential(defaultCredentialName);
    }

    /**
     * Gets a credential by alias.
     * Credentials are cached for performance.
     *
     * @param alias The alias of the credential in the keystore
     * @return The credential
     * @throws RuntimeException if credential cannot be retrieved
     */
    public Credential getCredential(String alias) {
        // Check cache first
        if (credentialCache.containsKey(alias)) {
            LOG.debug("Returning cached credential for alias: {}", alias);
            return credentialCache.get(alias);
        }

        try {
            // Validate alias exists
            if (!keyStore.containsAlias(alias)) {
                throw new IllegalArgumentException("KeyStore does not contain alias: " + alias);
            }

            // Get password for this alias
            String password = passwords.get(alias);
            if (password == null) {
                throw new IllegalArgumentException("No password configured for alias: " + alias);
            }

            // Retrieve private key
            PrivateKey privateKey = (PrivateKey) keyStore.getKey(
                    alias,
                    password.toCharArray()
            );

            if (privateKey == null) {
                throw new IllegalStateException("No private key found for alias: " + alias);
            }

            // Retrieve certificate
            X509Certificate certificate = (X509Certificate) keyStore.getCertificate(alias);

            if (certificate == null) {
                throw new IllegalStateException("No certificate found for alias: " + alias);
            }

            // Create BasicX509Credential
            BasicX509Credential credential = new BasicX509Credential(certificate, privateKey);
            credential.setEntityId(alias);

            // Retrieve certificate chain if available
            java.security.cert.Certificate[] certChain = keyStore.getCertificateChain(alias);
            if (certChain != null && certChain.length > 0) {
                List<X509Certificate> certList = new ArrayList<>();
                for (java.security.cert.Certificate cert : certChain) {
                    if (cert instanceof X509Certificate) {
                        certList.add((X509Certificate) cert);
                    }
                }
                credential.setEntityCertificateChain(certList);
            }

            // Cache the credential
            credentialCache.put(alias, credential);

            LOG.debug("Created and cached credential for alias: {}", alias);
            return credential;

        } catch (KeyStoreException e) {
            throw new RuntimeException("KeyStore error while retrieving credential for alias: " + alias, e);
        } catch (UnrecoverableKeyException e) {
            throw new RuntimeException("Cannot recover key for alias: " + alias + " - check password", e);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Algorithm not found while retrieving key for alias: " + alias, e);
        } catch (ClassCastException e) {
            throw new RuntimeException("Key or certificate has wrong type for alias: " + alias, e);
        }
    }

    /**
     * Resolves a single credential based on entity ID.
     * This method is compatible with the old JKSKeyManager API.
     *
     * @param entityId The entity ID to resolve
     * @return The credential for the entity
     */
    public Credential resolveSingle(String entityId) {
        if (entityId == null) {
            return getDefaultCredential();
        }

        try {
            if (keyStore.containsAlias(entityId)) {
                return getCredential(entityId);
            } else {
                LOG.warn("No credential found for entity ID: {}, returning default", entityId);
                return getDefaultCredential();
            }
        } catch (KeyStoreException e) {
            LOG.error("Error resolving credential for entity ID: {}", entityId, e);
            return getDefaultCredential();
        }
    }

    /**
     * Gets all available credential aliases.
     *
     * @return Set of all aliases in the keystore
     */
    public Set<String> getAvailableCredentials() {
        try {
            Set<String> aliases = new HashSet<>();
            Enumeration<String> aliasEnum = keyStore.aliases();
            while (aliasEnum.hasMoreElements()) {
                aliases.add(aliasEnum.nextElement());
            }
            return Collections.unmodifiableSet(aliases);
        } catch (KeyStoreException e) {
            LOG.error("Error retrieving available credentials", e);
            return Collections.emptySet();
        }
    }

    /**
     * Checks if an alias exists in the keystore.
     *
     * @param alias The alias to check
     * @return true if the alias exists, false otherwise
     */
    public boolean containsAlias(String alias) {
        try {
            return keyStore.containsAlias(alias);
        } catch (KeyStoreException e) {
            LOG.error("Error checking alias existence: {}", alias, e);
            return false;
        }
    }

    /**
     * Gets the underlying KeyStore.
     * Useful for advanced operations or when migrating credentials.
     *
     * @return The KeyStore
     */
    public KeyStore getKeyStore() {
        return keyStore;
    }

    /**
     * Gets the default credential name.
     *
     * @return The alias of the default credential
     */
    public String getDefaultCredentialName() {
        return defaultCredentialName;
    }

    /**
     * Clears the credential cache.
     * Useful when credentials have been updated in the keystore.
     */
    public void clearCache() {
        credentialCache.clear();
        LOG.info("Credential cache cleared");
    }

    /**
     * Gets information about a credential without loading the private key.
     *
     * @param alias The credential alias
     * @return Map containing credential information (subject, issuer, expiry, etc.)
     */
    public Map<String, String> getCredentialInfo(String alias) {
        Map<String, String> info = new HashMap<>();

        try {
            if (!keyStore.containsAlias(alias)) {
                info.put("error", "Alias not found");
                return info;
            }

            X509Certificate cert = (X509Certificate) keyStore.getCertificate(alias);
            if (cert != null) {
                info.put("subject", cert.getSubjectX500Principal().getName());
                info.put("issuer", cert.getIssuerX500Principal().getName());
                info.put("notBefore", cert.getNotBefore().toString());
                info.put("notAfter", cert.getNotAfter().toString());
                info.put("serialNumber", cert.getSerialNumber().toString());
                info.put("signatureAlgorithm", cert.getSigAlgName());
            }

        } catch (Exception e) {
            LOG.error("Error getting credential info for alias: {}", alias, e);
            info.put("error", e.getMessage());
        }

        return info;
    }

    @Override
    public String toString() {
        return "KeyManager{" +
                "defaultCredentialName='" + defaultCredentialName + '\'' +
                ", availableCredentials=" + getAvailableCredentials().size() +
                '}';
    }
}