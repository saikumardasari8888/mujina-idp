package mujina.idp;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mujina.api.IdpConfiguration;
import mujina.saml.SAMLAttribute;
import mujina.saml.SAMLPrincipal;
import org.opensaml.saml.saml2.core.AuthnContext;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.NameIDType;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Controller;
import org.springframework.util.CollectionUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;

import java.util.*;

import static java.util.Collections.singletonList;
import static java.util.stream.Collectors.toList;

/**
 * Controller for handling SAML Single Sign-On requests
 * Updated for OpenSAML 5.x and Spring Boot 3.4.1
 */
@Controller
public class SsoController {

    private final SAMLMessageHandler samlMessageHandler;
    private final IdpConfiguration idpConfiguration;

    @Autowired
    public SsoController(SAMLMessageHandler samlMessageHandler,
                         IdpConfiguration idpConfiguration) {
        this.samlMessageHandler = samlMessageHandler;
        this.idpConfiguration = idpConfiguration;
    }

    /**
     * Handle GET requests to SingleSignOnService (HTTP-Redirect binding)
     */
    @GetMapping("/SingleSignOnService")
    public void singleSignOnServiceGet(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws Exception {
        doSSO(request, response, authentication, false);
    }

    /**
     * Handle POST requests to SingleSignOnService (HTTP-POST binding)
     */
    @PostMapping("/SingleSignOnService")
    public void singleSignOnServicePost(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws Exception {
        doSSO(request, response, authentication, true);
    }

    /**
     * Process SSO request and send SAML response
     */
    @SuppressWarnings("unchecked")
    private void doSSO(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication,
            boolean isPost) throws Exception {

        // Extract AuthnRequest
        SAMLMessageHandler.AuthnRequestContext context =
                samlMessageHandler.extractAuthnRequest(request, isPost);

        AuthnRequest authnRequest = context.getAuthnRequest();
        String relayState = context.getRelayState();

        // Determine ACS URL
        String assertionConsumerServiceURL = determineAcsUrl(authnRequest);

        // Get authentication details (attributes from form)
        Map<String, String[]> parameterMap = (Map<String, String[]>) authentication.getDetails();

        // Get AuthnContextClassRef
        String authnContextClassRefValue = getAuthnContextClassRef(parameterMap);

        // Build attributes
        List<SAMLAttribute> attributes = buildAttributes(authentication, parameterMap);

        // Create SAMLPrincipal
        SAMLPrincipal principal = new SAMLPrincipal(
                authentication.getName(),
                attributes.stream()
                        .filter(attr -> "urn:oasis:names:tc:SAML:1.1:nameid-format".equals(attr.getName()))
                        .findFirst()
                        .map(SAMLAttribute::getValue)
                        .orElse(NameIDType.UNSPECIFIED),
                attributes,
                authnRequest.getIssuer() != null ? authnRequest.getIssuer().getValue() : "unknown",
                authnRequest.getID(),
                assertionConsumerServiceURL,
                relayState
        );

        // Send SAML Response
        samlMessageHandler.sendAuthnResponse(principal, authnContextClassRefValue, response);
    }

    /**
     * Determine the Assertion Consumer Service URL
     */
    private String determineAcsUrl(AuthnRequest authnRequest) {
        // Check if IDP configuration has an override
        if (idpConfiguration.getAcsEndpoint() != null) {
            return idpConfiguration.getAcsEndpoint();
        }

        // Otherwise use the ACS URL from the AuthnRequest
        if (authnRequest.getAssertionConsumerServiceURL() != null) {
            return authnRequest.getAssertionConsumerServiceURL();
        }

        throw new IllegalArgumentException(
                "No Assertion Consumer Service URL found in request or configuration"
        );
    }

    /**
     * Get AuthnContextClassRef from request parameters
     */
    private String getAuthnContextClassRef(Map<String, String[]> parameterMap) {
        String[] authnContextClassRefs = parameterMap.get("authn-context-class-ref-value");

        if (authnContextClassRefs != null && authnContextClassRefs.length > 0) {
            return authnContextClassRefs[0];
        }

        return AuthnContext.PASSWORD_AUTHN_CTX;
    }

    /**
     * Build SAML attributes from authentication and request parameters
     */
    @SuppressWarnings("unchecked")
    private List<SAMLAttribute> buildAttributes(
            Authentication authentication,
            Map<String, String[]> parameterMap) {

        String uid = authentication.getName();

        // Start with global IDP attributes
        Map<String, List<String>> result = new HashMap<>(idpConfiguration.getAttributes());

        // Add user-specific attributes if the user exists
        idpConfiguration.getUsers().stream()
                .filter(user -> user.getPrincipal().equals(uid))
                .findAny()
                .map(FederatedUserAuthenticationToken::getAttributes)
                .ifPresent(result::putAll);

        // Add attributes from request parameters (from login form)
        parameterMap.forEach((key, values) -> {
            result.put(key, Arrays.asList(values));
        });

        // Remove the authn-context-class-ref-value (not an attribute)
        result.remove("authn-context-class-ref-value");

        // Check if user wants to be persisted
        if (parameterMap.containsKey("persist-me") &&
                "on".equalsIgnoreCase(parameterMap.get("persist-me")[0])) {

            result.remove("persist-me");

            // Create and save user
            FederatedUserAuthenticationToken token = new FederatedUserAuthenticationToken(
                    uid,
                    authentication.getCredentials(),
                    Arrays.asList(new SimpleGrantedAuthority("ROLE_USER"))
            );
            token.setAttributes(new TreeMap<>(result));

            // Remove existing user with same name
            idpConfiguration.getUsers().removeIf(
                    existingUser -> existingUser.getPrincipal().equals(uid)
            );
            idpConfiguration.getUsers().add(token);
        }

        // Generate dynamic attribute values
        Map<String, String> standardAttributes = idpConfiguration.getStandardAttributes().getAttributes();
        Map<String, List<String>> replacements = new HashMap<>();

        String mail = String.format("%s@%s",
                uid.replaceAll("[^a-zA-Z0-9]", ""),
                "example.com"
        ).toLowerCase();

        String givenName = uid.substring(0, 1).toUpperCase() + uid.substring(1);

        result.keySet().forEach(key -> {
            String standardValue = standardAttributes.get(key);
            List<String> resultValues = result.get(key);

            // Only override attributes that match the standard value
            if (StringUtils.hasText(standardValue) &&
                    !CollectionUtils.isEmpty(resultValues) &&
                    resultValues.get(0).equals(standardValue)) {

                switch (key) {
                    case "urn:mace:dir:attribute-def:cn":
                    case "urn:mace:dir:attribute-def:displayName":
                        replacements.put(key, List.of(givenName + " Doe"));
                        break;
                    case "urn:mace:dir:attribute-def:givenName":
                        replacements.put(key, List.of(givenName));
                        break;
                    case "urn:mace:dir:attribute-def:mail":
                    case "urn:mace:dir:attribute-def:eduPersonPrincipalName":
                    case "urn:oasis:names:tc:SAML:attribute:subject-id":
                        replacements.put(key, List.of(mail));
                        break;
                }
            }
        });

        result.putAll(replacements);

        // Convert to SAMLAttribute list, filtering empty values
        return result.entrySet().stream()
                .filter(entry -> !entry.getValue().stream().allMatch(String::isEmpty))
                .map(entry -> {
                    if (entry.getKey().equals("urn:mace:dir:attribute-def:uid")) {
                        return new SAMLAttribute(entry.getKey(), singletonList(uid));
                    } else {
                        return new SAMLAttribute(entry.getKey(), entry.getValue());
                    }
                })
                .collect(toList());
    }
}