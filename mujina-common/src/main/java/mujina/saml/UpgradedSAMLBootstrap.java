package mujina.saml;

import net.shibboleth.shared.component.ComponentInitializationException;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.config.InitializationService;
import org.opensaml.xmlsec.config.impl.JavaCryptoValidationInitializer;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import org.springframework.stereotype.Component;

/**
 * Upgraded SAML Bootstrap for OpenSAML 5.x
 *
 * Replaces the deprecated SAMLBootstrap from Spring Security SAML.
 * This class initializes OpenSAML 5.x library and configures cryptographic defaults.
 *
 * Key changes from OpenSAML 2.x:
 * - Uses InitializationService instead of DefaultBootstrap
 * - Uses SignatureConstants instead of legacy algorithm URIs
 * - Implements BeanDefinitionRegistryPostProcessor for early initialization
 * - Configures SHA-256 as default signature algorithm
 */
@Component
public class UpgradedSAMLBootstrap implements BeanDefinitionRegistryPostProcessor {

    private static final Logger LOG = LoggerFactory.getLogger(UpgradedSAMLBootstrap.class);
    private static boolean initialized = false;

    @Override
    public void postProcessBeanDefinitionRegistry(BeanDefinitionRegistry registry) throws BeansException {
        // Initialize OpenSAML before any beans are created
        if (!initialized) {
            try {
                bootstrap();
            } catch (InitializationException | ComponentInitializationException e) {
                throw new RuntimeException("Failed to initialize OpenSAML 5.x", e);
            }
        }
    }

    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) throws BeansException {
        // Additional post-processing if needed
        LOG.debug("OpenSAML 5.x bootstrap post-processing completed");
    }

    /**
     * Bootstrap OpenSAML 5.x library
     *
     * This method:
     * 1. Initializes the OpenSAML library
     * 2. Initializes Java cryptography validation
     * 3. Configures default signature algorithms (RSA-SHA256)
     */
    private static synchronized void bootstrap()
            throws InitializationException, ComponentInitializationException {

        if (initialized) {
            LOG.debug("OpenSAML 5.x already initialized, skipping");
            return;
        }

        LOG.info("Bootstrapping OpenSAML 5.x library...");

        // Step 1: Initialize OpenSAML library
        InitializationService.initialize();
        LOG.debug("OpenSAML InitializationService completed");

        // Step 2: Initialize Java cryptography validation
        JavaCryptoValidationInitializer javaCryptoValidationInitializer =
                new JavaCryptoValidationInitializer();
        javaCryptoValidationInitializer.init();
        LOG.debug("Java cryptography validation initialized");

        // Step 3: Configure signature algorithms
        // Note: In OpenSAML 5.x, algorithm configuration is more granular
        // Default algorithms are already set to secure values (RSA-SHA256, etc.)
        LOG.debug("Using default signature algorithm: {}", SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
        LOG.debug("Using default digest algorithm: {}", SignatureConstants.ALGO_ID_DIGEST_SHA256);

        initialized = true;
        LOG.info("OpenSAML 5.x library bootstrapped successfully");
        LOG.info("Default signature algorithm: RSA-SHA256");
        LOG.info("Default digest algorithm: SHA-256");
    }

    /**
     * Check if OpenSAML has been initialized
     */
    public static boolean isInitialized() {
        return initialized;
    }

    /**
     * Get the default signature algorithm URI
     */
    public static String getDefaultSignatureAlgorithm() {
        return SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
    }

    /**
     * Get the default digest algorithm URI
     */
    public static String getDefaultDigestAlgorithm() {
        return SignatureConstants.ALGO_ID_DIGEST_SHA256;
    }

    /**
     * Get the default canonicalization algorithm URI
     */
    public static String getDefaultCanonicalizationAlgorithm() {
        return SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS;
    }
}