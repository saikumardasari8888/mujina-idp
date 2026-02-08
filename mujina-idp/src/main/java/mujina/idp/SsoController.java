package mujina.idp;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import mujina.api.IdpConfiguration;
import mujina.saml.SAMLAttribute;
import mujina.saml.SAMLPrincipal;
import org.opensaml.messaging.context.MessageContext;
import org.opensaml.saml.common.messaging.context.SAMLBindingContext;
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
 * SSO Controller for OpenSAML 5.x migration.
 * Handles Single Sign-On authentication requests and responses.
 */
@Controller
public class SsoController {

    @Autowired
    private SAMLMessageHandler samlMessageHandler;

    @Autowired
    private IdpConfiguration idpConfiguration;

    @GetMapping("/SingleSignOnService")
    public void singleSignOnServiceGet(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws Exception {
        doSSO(request, response, authentication, false);
    }

    @PostMapping("/SingleSignOnService")
    public void singleSignOnServicePost(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws Exception {
        doSSO(request, response, authentication, true);
    }

    @SuppressWarnings("unchecked")
    private void doSSO(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication,
            boolean postRequest) throws Exception {

        // Extract SAML message context
        MessageContext messageContext = samlMessageHandler.extractSAMLMessageContext(
                request, response, postRequest);

        AuthnRequest authnRequest = (AuthnRequest) messageContext.getMessage();

        // Determine ACS endpoint
        String assertionConsumerServiceURL = idpConfiguration.getAcsEndpoint() != null ?
                idpConfiguration.getAcsEndpoint() :
                authnRequest.getAssertionConsumerServiceURL();

        // Get authentication context class ref from request parameters
        Map<String, String[]> parameterMap =
                (Map<String, String[]>) authentication.getDetails();
        String[] authnContextClassRefs = parameterMap.get("authn-context-class-ref-value");

        // Build attributes
        List<SAMLAttribute> attributes = buildAttributes(authentication);

        // Determine authentication context
        String authnContextClassRefValue = authnContextClassRefs != null ?
                authnContextClassRefs[0] : AuthnContext.PASSWORD_AUTHN_CTX;

        // Extract relay state from binding context
        String relayState = null;
        SAMLBindingContext bindingContext = messageContext.getSubcontext(
                SAMLBindingContext.class, false);
        if (bindingContext != null) {
            relayState = bindingContext.getRelayState();
        }

        // Build SAML principal
        SAMLPrincipal principal = new SAMLPrincipal(
                authentication.getName(),
                attributes.stream()
                        .filter(attr -> "urn:oasis:names:tc:SAML:1.1:nameid-format"
                                .equals(attr.getName()))
                        .findFirst()
                        .map(SAMLAttribute::getValue)
                        .orElse(NameIDType.UNSPECIFIED),
                attributes,
                authnRequest.getIssuer().getValue(),
                authnRequest.getID(),
                assertionConsumerServiceURL,
                relayState);

        // Send authentication response
        samlMessageHandler.sendAuthnResponse(
                principal, authnContextClassRefValue, response);
    }

    @SuppressWarnings("unchecked")
    private List<SAMLAttribute> buildAttributes(Authentication authentication) {
        String uid = authentication.getName();
        Map<String, List<String>> result = new TreeMap<>(
                idpConfiguration.getAttributes());

        // Add user-specific attributes if available
        Optional<Map<String, List<String>>> optionalMap = idpConfiguration.getUsers()
                .stream()
                .filter(user -> user.getPrincipal().equals(uid))
                .findAny()
                .map(FederatedUserAuthenticationToken::getAttributes);
        optionalMap.ifPresent(result::putAll);

        // Add request parameters as attributes
        Map<String, String[]> parameterMap =
                (Map<String, String[]>) authentication.getDetails();
        parameterMap.forEach((key, values) -> {
            result.put(key, Arrays.asList(values));
        });

        // Remove internal parameters
        if (parameterMap.containsKey("authn-context-class-ref-value")) {
            result.remove("authn-context-class-ref-value");
        }

        // Handle persistent attributes
        if (parameterMap.containsKey("persist-me") &&
                "on".equalsIgnoreCase(parameterMap.get("persist-me")[0])) {
            result.remove("persist-me");
            FederatedUserAuthenticationToken token =
                    new FederatedUserAuthenticationToken(
                            uid,
                            authentication.getCredentials(),
                            Arrays.asList(new SimpleGrantedAuthority("ROLE_USER")));
            token.setAttributes(new TreeMap<>(result));
            idpConfiguration.getUsers().removeIf(
                    existingUser -> existingUser.getPrincipal().equals(uid));
            idpConfiguration.getUsers().add(token);
        }

        // Apply standard attribute replacements
        Map<String, String> standardAttributes =
                idpConfiguration.getStandardAttributes().getAttributes();
        Map<String, List<String>> replacements = new TreeMap<>();
        String mail = String.format("%s@%s",
                        uid.replaceAll("[^a-zA-Z0-9]", ""),
                        "example.com")
                .toLowerCase();
        String givenName = uid.substring(0, 1).toUpperCase() + uid.substring(1);

        result.keySet().forEach(key -> {
            String standardValue = standardAttributes.get(key);
            List<String> resultValues = result.get(key);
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

        // Filter and build SAMLAttribute list
        return result.entrySet().stream()
                .filter(entry -> !entry.getValue().stream()
                        .allMatch(s -> !StringUtils.hasText(s)))
                .map(entry -> entry.getKey()
                        .equals("urn:mace:dir:attribute-def:uid") ?
                        new SAMLAttribute(entry.getKey(), singletonList(uid)) :
                        new SAMLAttribute(entry.getKey(), entry.getValue()))
                .collect(toList());
    }
}