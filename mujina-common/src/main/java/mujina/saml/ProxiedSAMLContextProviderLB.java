package mujina.saml;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.opensaml.messaging.context.BaseContext;
import org.opensaml.messaging.context.MessageContext;
import org.opensaml.saml.common.messaging.context.SAMLBindingContext;
import org.opensaml.saml.common.messaging.context.SAMLEndpointContext;
import org.opensaml.saml.common.messaging.context.SAMLPeerEntityContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;

/**
 * SAML Context Provider for load-balanced environments
 * Updated for OpenSAML 5.x - replaces deprecated SAMLContextProviderLB
 */
public class ProxiedSAMLContextProviderLB {

    private static final Logger LOG = LoggerFactory.getLogger(ProxiedSAMLContextProviderLB.class);

    private final String serverName;
    private final String scheme;
    private final int serverPort;
    private final String contextPath;
    private final boolean includeServerPortInRequestURL;

    public ProxiedSAMLContextProviderLB(URI baseUri) {
        this.serverName = baseUri.getHost();
        this.scheme = baseUri.getScheme();
        this.serverPort = baseUri.getPort();
        this.contextPath = "";

        this.includeServerPortInRequestURL = baseUri.getPort() > 0 &&
                !(("http".equals(scheme) && baseUri.getPort() == 80) ||
                        ("https".equals(scheme) && baseUri.getPort() == 443));

        LOG.debug("Initialized ProxiedSAMLContextProviderLB with serverName={}, scheme={}, port={}",
                serverName, scheme, serverPort);
    }

    public MessageContext populateContext(HttpServletRequest request, HttpServletResponse response) {

        MessageContext messageContext = new MessageContext();

        // SAML Peer Entity Context
        SAMLPeerEntityContext peerContext =
                messageContext.getSubcontext(SAMLPeerEntityContext.class, true);

        // SAML Endpoint Context
        SAMLEndpointContext endpointContext =
                peerContext.getSubcontext(SAMLEndpointContext.class, true);

        // SAML Binding Context
        SAMLBindingContext bindingContext =
                messageContext.getSubcontext(SAMLBindingContext.class, true);

        // Store request/response in OpenSAML compatible subcontexts
        messageContext.getSubcontext(HttpServletRequestContext.class, true)
                .setRequest(request);

        messageContext.getSubcontext(HttpServletResponseContext.class, true)
                .setResponse(response);

        LOG.debug("Populated SAML message context for request: {}", request.getRequestURI());

        return messageContext;
    }

    public String getEntityBaseURL() {
        StringBuilder sb = new StringBuilder();
        sb.append(scheme).append("://").append(serverName);

        if (includeServerPortInRequestURL) {
            sb.append(":").append(serverPort);
        }

        if (contextPath != null && !contextPath.isEmpty()) {
            sb.append(contextPath);
        }

        return sb.toString();
    }

    public String getServerName() {
        return serverName;
    }

    public String getScheme() {
        return scheme;
    }

    public int getServerPort() {
        return serverPort;
    }

    public String getContextPath() {
        return contextPath;
    }

    /**
     * Context holder for HttpServletRequest (MUST extend BaseContext)
     */
    public static class HttpServletRequestContext extends BaseContext {
        private HttpServletRequest request;

        public HttpServletRequest getRequest() {
            return request;
        }

        public void setRequest(HttpServletRequest request) {
            this.request = request;
        }
    }

    /**
     * Context holder for HttpServletResponse (MUST extend BaseContext)
     */
    public static class HttpServletResponseContext extends BaseContext {
        private HttpServletResponse response;

        public HttpServletResponse getResponse() {
            return response;
        }

        public void setResponse(HttpServletResponse response) {
            this.response = response;
        }
    }
}
