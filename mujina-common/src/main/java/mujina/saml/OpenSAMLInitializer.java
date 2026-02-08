package mujina.saml;

import net.shibboleth.shared.component.ComponentInitializationException;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.config.InitializationService;
import org.opensaml.xmlsec.config.impl.JavaCryptoValidationInitializer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * OpenSAML 5.x Bootstrap Configuration
 * Replaces the deprecated SAMLBootstrap from Spring Security SAML
 */
@Configuration
public class OpenSAMLInitializer {

    private static final Logger LOG = LoggerFactory.getLogger(OpenSAMLInitializer.class);
    private static boolean initialized = false;

    @Bean
    public OpenSAMLBootstrap openSAMLBootstrap() throws InitializationException, ComponentInitializationException {
        return new OpenSAMLBootstrap();
    }

    public static class OpenSAMLBootstrap {

        public OpenSAMLBootstrap() throws InitializationException, ComponentInitializationException {
            if (!initialized) {
                LOG.info("Initializing OpenSAML 5.x library...");

                // Initialize the library
                InitializationService.initialize();

                // Initialize Java cryptography validation
                JavaCryptoValidationInitializer javaCryptoValidationInitializer =
                        new JavaCryptoValidationInitializer();
                javaCryptoValidationInitializer.init();

                initialized = true;
                LOG.info("OpenSAML 5.x library initialized successfully");
            }
        }
    }
}