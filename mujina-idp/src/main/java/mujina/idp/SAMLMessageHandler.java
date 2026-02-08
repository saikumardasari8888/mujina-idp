package mujina.idp;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mujina.api.IdpConfiguration;
import mujina.saml.ProxiedSAMLContextProviderLB;
import mujina.saml.SAMLBuilder;
import mujina.saml.SAMLPrincipal;
import net.shibboleth.shared.component.ComponentInitializationException;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.MarshallingException;
import org.opensaml.messaging.context.MessageContext;
import org.opensaml.messaging.decoder.MessageDecoder;
import org.opensaml.messaging.decoder.MessageDecodingException;
import org.opensaml.messaging.encoder.MessageEncoder;
import org.opensaml.messaging.encoder.MessageEncodingException;
import org.opensaml.messaging.handler.MessageHandlerChain;
import org.opensaml.saml.common.SAMLObject;
import org.opensaml.saml.common.messaging.context.SAMLBindingContext;
import org.opensaml.saml.common.messaging.context.SAMLEndpointContext;
import org.opensaml.saml.common.messaging.context.SAMLPeerEntityContext;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.saml.saml2.metadata.Endpoint;
import org.opensaml.saml.saml2.metadata.SingleSignOnService;
import org.opensaml.security.credential.Credential;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.context.SecurityParametersContext;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Instant;
import java.util.Collection;

import static mujina.saml.SAMLBuilder.*;

/**
 * Handles SAML message processing for the IDP.
 * Updated for OpenSAML 5.x API.
 *
 * This class is responsible for:
 * - Decoding incoming SAML authentication requests
 * - Validating the requests
 * - Building and encoding SAML responses
 * - Managing message security
 */
public class SAMLMessageHandler {

    private static final Logger LOG = LoggerFactory.getLogger(SAMLMessageHandler.class);

    private final KeyManager keyManager;
    private final Collection<MessageDecoder> decoders;
    private final MessageEncoder encoder;
    private final MessageHandlerChain securityHandlerChain;
    private final IdpConfiguration idpConfiguration;
    private final ProxiedSAMLContextProviderLB contextProvider;

    /**
     * Creates a new SAMLMessageHandler.
     *
     * @param keyManager The key manager for credential operations
     * @param decoders Collection of message decoders (HTTP-POST, HTTP-Redirect)
     * @param encoder Message encoder for responses
     * @param securityHandlerChain Security handler chain for message validation
     * @param idpConfiguration IDP configuration
     * @param idpBaseUrl Base URL of the IDP
     */
    public SAMLMessageHandler(
            KeyManager keyManager,
            Collection<MessageDecoder> decoders,
            MessageEncoder encoder,
            MessageHandlerChain securityHandlerChain,
            IdpConfiguration idpConfiguration,
            String idpBaseUrl) throws URISyntaxException {

        this.keyManager = keyManager;
        this.encoder = encoder;
        this.decoders = decoders;
        this.securityHandlerChain = securityHandlerChain;
        this.idpConfiguration = idpConfiguration;
        this.contextProvider = new ProxiedSAMLContextProviderLB(new URI(idpBaseUrl));

        LOG.info("SAMLMessageHandler initialized with base URL: {}", idpBaseUrl);
    }

    /**
     * Extracts and validates the SAML message context from an HTTP request.
     *
     * @param request The HTTP servlet request
     * @param response The HTTP servlet response
     * @param postRequest True if this is a POST request, false for GET/Redirect
     * @return The message context containing the decoded SAML message
     * @throws Exception if decoding or validation fails
     */
    public MessageContext extractSAMLMessageContext(
            HttpServletRequest request,
            HttpServletResponse response,
            boolean postRequest) throws Exception {

        LOG.debug("Extracting SAML message context, POST request: {}", postRequest);

        // Create message context
        MessageContext messageContext = new MessageContext();

        // Populate context with HTTP request/response information
        contextProvider.populateGenericContext(request, response, messageContext);

        // Select appropriate decoder based on binding
        MessageDecoder decoder = getDecoder(postRequest);

        // Decode the message
        try {
            decoder.setHttpServletRequest(request);
            decoder.decode();

            // Get the decoded message context
            MessageContext decodedContext = decoder.getMessageContext();
            SAMLObject inboundMessage = (SAMLObject) decodedContext.getMessage();

            if (inboundMessage == null) {
                throw new MessageDecodingException("No SAML message found in request");
            }

            // Set the message in our context
            messageContext.setMessage(inboundMessage);

            // Copy binding context if present
            SAMLBindingContext bindingContext = decodedContext.getSubcontext(
                    SAMLBindingContext.class, false);
            if (bindingContext != null) {
                messageContext.addSubcontext(bindingContext);
            }

            LOG.debug("Successfully decoded SAML message of type: {}",
                    inboundMessage.getClass().getSimpleName());

        } catch (MessageDecodingException e) {
            LOG.error("Failed to decode SAML message", e);
            throw new Exception("SAML message decoding failed", e);
        } catch (ComponentInitializationException e) {
            LOG.error("Failed to initialize decoder", e);
            throw new Exception("Decoder initialization failed", e);
        }

        // Validate the message
        AuthnRequest authnRequest = (AuthnRequest) messageContext.getMessage();
        validateAuthnRequest(authnRequest);

        // Apply security handlers
        if (securityHandlerChain != null) {
            try {
                securityHandlerChain.invoke(messageContext);
            } catch (Exception e) {
                LOG.error("Security validation failed", e);
                throw new Exception("SAML message security validation failed", e);
            }
        }

        return messageContext;
    }

    /**
     * Selects the appropriate decoder based on the binding type.
     */
    private MessageDecoder getDecoder(boolean postRequest) {
        String bindingUri = postRequest ?
                "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" :
                "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

        return decoders.stream()
                .filter(decoder -> {
                    try {
                        return decoder.getBindingURI().equals(bindingUri);
                    } catch (Exception e) {
                        LOG.warn("Error getting binding URI from decoder", e);
                        return false;
                    }
                })
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "No decoder found for binding: " + bindingUri));
    }

    /**
     * Validates an AuthnRequest.
     */
    private void validateAuthnRequest(AuthnRequest authnRequest) {
        if (authnRequest == null) {
            throw new IllegalArgumentException("AuthnRequest cannot be null");
        }

        if (authnRequest.getIssuer() == null ||
                authnRequest.getIssuer().getValue() == null) {
            throw new IllegalArgumentException("AuthnRequest missing Issuer");
        }

        if (authnRequest.getID() == null) {
            throw new IllegalArgumentException("AuthnRequest missing ID");
        }

        LOG.debug("AuthnRequest validated successfully. ID: {}, Issuer: {}",
                authnRequest.getID(), authnRequest.getIssuer().getValue());
    }

    /**
     * Sends an authentication response to the service provider.
     *
     * @param principal The authenticated principal
     * @param authnContextClassRefValue The authentication context class reference
     * @param response The HTTP response to write to
     * @throws Exception if response generation or encoding fails
     */
    public void sendAuthnResponse(
            SAMLPrincipal principal,
            String authnContextClassRefValue,
            HttpServletResponse response) throws Exception {

        LOG.debug("Sending AuthnResponse for principal: {}", principal.getNameID());

        // Build the status
        Status status = buildStatus(StatusCode.SUCCESS);

        // Get signing credential
        String entityId = idpConfiguration.getEntityId();
        Credential signingCredential = keyManager.getDefaultCredential();

        if (signingCredential == null) {
            throw new IllegalStateException("No signing credential available");
        }

        // Build the response
        Response authResponse = buildSAMLObject(Response.class, Response.DEFAULT_ELEMENT_NAME);
        Issuer issuer = buildIssuer(entityId);

        authResponse.setIssuer(issuer);
        authResponse.setID(SAMLBuilder.randomSAMLId());
        authResponse.setIssueInstant(Instant.now());
        authResponse.setInResponseTo(principal.getRequestID());

        // Build and sign the assertion
        Assertion assertion = buildAssertion(
                principal, authnContextClassRefValue, status, entityId);

        try {
            signAssertion(assertion, signingCredential);
        } catch (MarshallingException | SignatureException e) {
            LOG.error("Failed to sign assertion", e);
            throw new Exception("Assertion signing failed", e);
        }

        authResponse.getAssertions().add(assertion);
        authResponse.setDestination(principal.getAssertionConsumerServiceURL());
        authResponse.setStatus(status);

        // Create message context for encoding
        MessageContext messageContext = new MessageContext();
        messageContext.setMessage(authResponse);

        // Set peer entity context (the SP)
        SAMLPeerEntityContext peerContext =
                messageContext.ensureSubcontext(SAMLPeerEntityContext.class);
        peerContext.setEntityId(principal.getServiceProviderEntityID());

        // Set endpoint context
        SAMLEndpointContext endpointContext =
                peerContext.ensureSubcontext(SAMLEndpointContext.class);
        Endpoint endpoint = buildSAMLObject(
                Endpoint.class, SingleSignOnService.DEFAULT_ELEMENT_NAME);
        endpoint.setLocation(principal.getAssertionConsumerServiceURL());
        endpointContext.setEndpoint(endpoint);

        // Set binding context with relay state
        SAMLBindingContext bindingContext =
                messageContext.ensureSubcontext(SAMLBindingContext.class);
        bindingContext.setRelayState(principal.getRelayState());

        // Set signing parameters for the response
        SecurityParametersContext securityContext =
                messageContext.ensureSubcontext(SecurityParametersContext.class);
        SignatureSigningParameters signingParameters = new SignatureSigningParameters();
        signingParameters.setSigningCredential(signingCredential);
        signingParameters.setSignatureAlgorithm(
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
        signingParameters.setSignatureCanonicalizationAlgorithm(
                SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        securityContext.setSignatureSigningParameters(signingParameters);

        // Encode and send the response
        try {
            encoder.setMessageContext(messageContext);
            encoder.setHttpServletResponse(response);
            encoder.prepareContext();
            encoder.encode();

            LOG.info("AuthnResponse sent successfully to: {}",
                    principal.getAssertionConsumerServiceURL());

        } catch (MessageEncodingException e) {
            LOG.error("Failed to encode SAML response", e);
            throw new Exception("SAML response encoding failed", e);
        } catch (ComponentInitializationException e) {
            LOG.error("Failed to initialize encoder", e);
            throw new Exception("Encoder initialization failed", e);
        }
    }
}