package mujina.idp;

import mujina.api.IdpConfiguration;
import mujina.saml.KeyStoreLocator;
import mujina.saml.UpgradedSAMLBootstrap;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.xml.ParserPool;
import org.apache.velocity.app.VelocityEngine;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.messaging.handler.MessageHandler;
import org.opensaml.messaging.handler.impl.BasicMessageHandlerChain;
import org.opensaml.saml.common.binding.security.impl.MessageLifetimeSecurityHandler;
import org.opensaml.saml.common.binding.security.impl.ReceivedEndpointSecurityHandler;
import org.opensaml.saml.saml2.binding.decoding.impl.HTTPPostDecoder;
import org.opensaml.saml.saml2.binding.decoding.impl.HTTPRedirectDeflateDecoder;
import org.opensaml.saml.saml2.binding.encoding.impl.HTTPPostSimpleSignEncoder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.ServletContextInitializer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import jakarta.servlet.SessionCookieConfig;
import java.io.IOException;
import java.net.URISyntaxException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.spec.InvalidKeySpecException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Web Security Configuration for Mujina IDP.
 * Migrated to Spring Security 6.x and OpenSAML 5.x.
 *
 * Key Changes from Spring Boot 2.x:
 * - Uses SecurityFilterChain instead of WebSecurityConfigurerAdapter
 * - Uses custom KeyManager instead of JKSKeyManager
 * - Updated to OpenSAML 5.x API
 * - Uses jakarta.servlet instead of javax.servlet
 */
@Configuration
@EnableWebSecurity
public class WebSecurityConfigurer {

    @Value("${secure_cookie}")
    private boolean secureCookie;

    @Autowired
    private IdpConfiguration idpConfiguration;

    /**
     * Creates the SAML message handler with updated OpenSAML 5.x API.
     */
    @Bean
    public SAMLMessageHandler samlMessageHandler(
            @Value("${idp.clock_skew}") int clockSkew,
            @Value("${idp.expires}") int expires,
            @Value("${idp.base_url}") String idpBaseUrl,
            @Value("${idp.compare_endpoints}") boolean compareEndpoints,
            IdpConfiguration idpConfiguration,
            KeyManager keyManager) throws Exception {

        // Get the shared parser pool from OpenSAML registry
        ParserPool parserPool = XMLObjectProviderRegistrySupport.getParserPool();

        // Create message lifetime security handler
        MessageLifetimeSecurityHandler lifetimeHandler = new MessageLifetimeSecurityHandler();
        lifetimeHandler.setClockSkew(clockSkew * 1000L); // Convert seconds to milliseconds
        lifetimeHandler.setMessageLifetime(expires * 1000L); // Convert seconds to milliseconds

        // Create message handler chain
        List<MessageHandler> securityHandlers = new ArrayList<>();
        securityHandlers.add(lifetimeHandler);

        if (compareEndpoints) {
            // Add endpoint comparison security handler
            ReceivedEndpointSecurityHandler endpointHandler = new ReceivedEndpointSecurityHandler();
            securityHandlers.add(endpointHandler);
        }

        BasicMessageHandlerChain securityHandlerChain = new BasicMessageHandlerChain();
        securityHandlerChain.setHandlers(securityHandlers);

        try {
            securityHandlerChain.initialize();
        } catch (ComponentInitializationException e) {
            throw new RuntimeException("Failed to initialize security handler chain", e);
        }

        // Create HTTP decoders
        HTTPRedirectDeflateDecoder httpRedirectDeflateDecoder = new HTTPRedirectDeflateDecoder();
        httpRedirectDeflateDecoder.setParserPool(parserPool);
        try {
            httpRedirectDeflateDecoder.initialize();
        } catch (ComponentInitializationException e) {
            throw new RuntimeException("Failed to initialize HTTP Redirect decoder", e);
        }

        HTTPPostDecoder httpPostDecoder = new HTTPPostDecoder();
        httpPostDecoder.setParserPool(parserPool);
        try {
            httpPostDecoder.initialize();
        } catch (ComponentInitializationException e) {
            throw new RuntimeException("Failed to initialize HTTP POST decoder", e);
        }

        // Create HTTP encoder
        VelocityEngine velocityEngine = VelocityFactory.getEngine();
        HTTPPostSimpleSignEncoder httpPostSimpleSignEncoder = new HTTPPostSimpleSignEncoder();
        httpPostSimpleSignEncoder.setVelocityEngine(velocityEngine);
        httpPostSimpleSignEncoder.setHttpServletResponseSupplier(() -> null);

        try {
            httpPostSimpleSignEncoder.initialize();
        } catch (ComponentInitializationException e) {
            throw new RuntimeException("Failed to initialize HTTP POST encoder", e);
        }

        return new SAMLMessageHandler(
                keyManager,
                List.of(httpRedirectDeflateDecoder, httpPostDecoder),
                httpPostSimpleSignEncoder,
                securityHandlerChain,
                idpConfiguration,
                idpBaseUrl);
    }

    /**
     * Initializes OpenSAML library.
     * Must be a static bean to ensure it's created early in the Spring lifecycle.
     */
    @Bean
    public static UpgradedSAMLBootstrap samlBootstrap() {
        return new UpgradedSAMLBootstrap();
    }

    /**
     * Creates the KeyManager for SAML credential management.
     * This replaces the old JKSKeyManager from spring-security-saml.
     */
    @Bean
    public KeyManager keyManager(
            @Value("${idp.entity_id}") String idpEntityId,
            @Value("${idp.private_key}") String idpPrivateKey,
            @Value("${idp.certificate}") String idpCertificate,
            @Value("${idp.passphrase}") String idpPassphrase)
            throws InvalidKeySpecException, CertificateException,
            NoSuchAlgorithmException, KeyStoreException, IOException {

        // Create keystore
        KeyStore keyStore = KeyStoreLocator.createKeyStore(idpPassphrase);

        // Add the private key and certificate
        KeyStoreLocator.addPrivateKey(
                keyStore,
                idpEntityId,
                idpPrivateKey,
                idpCertificate,
                idpPassphrase
        );

        // Create and return KeyManager
        return new KeyManager(
                keyStore,
                Collections.singletonMap(idpEntityId, idpPassphrase),
                idpEntityId
        );
    }

    /**
     * Configures servlet context for session management.
     */
    @Bean
    public ServletContextInitializer servletContextInitializer() {
        return servletContext -> {
            SessionCookieConfig sessionCookieConfig = servletContext.getSessionCookieConfig();
            sessionCookieConfig.setName("mujinaIdpSessionId");
            sessionCookieConfig.setSecure(this.secureCookie);
            sessionCookieConfig.setHttpOnly(true);
        };
    }

    /**
     * Main security filter chain configuration.
     * Replaces the old configure(HttpSecurity http) method from WebSecurityConfigurerAdapter.
     */
    @Bean
    public SecurityFilterChain filterChain(
            HttpSecurity http,
            SAMLMessageHandler samlMessageHandler,
            AuthenticationManager authenticationManager) throws Exception {

        // Create the SAML attribute authentication filter
        SAMLAttributeAuthenticationFilter samlAuthFilter = new SAMLAttributeAuthenticationFilter();
        samlAuthFilter.setAuthenticationManager(authenticationManager);
        samlAuthFilter.setAuthenticationFailureHandler(
                new SimpleUrlAuthenticationFailureHandler("/login?error=true"));

        // Create the force authn filter
        ForceAuthnFilter forceAuthnFilter = new ForceAuthnFilter(samlMessageHandler);

        // Configure HTTP security
        http
                .csrf(csrf -> csrf.disable())
                .addFilterBefore(samlAuthFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(forceAuthnFilter, SAMLAttributeAuthenticationFilter.class)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/", "/metadata", "/favicon.ico", "/api/**",
                                "/*.css", "/*.js", "/internal/**").permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().hasRole("USER")
                )
                .formLogin(form -> form
                        .loginPage("/login")
                        .permitAll()
                        .failureUrl("/login?error=true")
                )
                .logout(logout -> logout
                        .logoutSuccessUrl("/")
                        .permitAll()
                );

        return http.build();
    }

    /**
     * Creates the authentication manager.
     * In Spring Security 6.x, we need to explicitly expose the AuthenticationManager as a bean.
     */
    @Bean
    public AuthenticationManager authenticationManager(HttpSecurity http) throws Exception {
        AuthenticationManagerBuilder authenticationManagerBuilder =
                http.getSharedObject(AuthenticationManagerBuilder.class);

        authenticationManagerBuilder.authenticationProvider(
                new AuthenticationProvider(idpConfiguration)
        );

        return authenticationManagerBuilder.build();
    }
}