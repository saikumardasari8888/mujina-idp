package mujina.idp;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.opensaml.messaging.context.MessageContext;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Filter to handle ForceAuthn parameter in SAML requests.
 * Updated for OpenSAML 5.x migration.
 */
public class ForceAuthnFilter extends OncePerRequestFilter {

    private final SAMLMessageHandler samlMessageHandler;

    public ForceAuthnFilter(SAMLMessageHandler samlMessageHandler) {
        this.samlMessageHandler = samlMessageHandler;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain) throws ServletException, IOException {

        String servletPath = request.getServletPath();
        if (servletPath == null ||
                !servletPath.endsWith("SingleSignOnService") ||
                request.getMethod().equalsIgnoreCase("GET")) {
            chain.doFilter(request, response);
            return;
        }

        try {
            MessageContext messageContext = samlMessageHandler.extractSAMLMessageContext(
                    request, response, request.getMethod().equalsIgnoreCase("POST"));

            // In OpenSAML 5.x, use getMessage() instead of getInboundSAMLMessage()
            AuthnRequest authnRequest = (AuthnRequest) messageContext.getMessage();
            if (authnRequest.isForceAuthn() != null && authnRequest.isForceAuthn()) {
                SecurityContextHolder.getContext().setAuthentication(null);
            }
        } catch (Exception e) {
            throw new IllegalArgumentException("Error processing SAML message", e);
        }

        chain.doFilter(request, response);
    }
}