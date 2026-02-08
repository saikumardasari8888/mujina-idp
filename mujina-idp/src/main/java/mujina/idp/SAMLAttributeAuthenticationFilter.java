package mujina.idp;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import java.util.Map;
import java.util.stream.Collectors;

/**
 * Authentication filter that captures SAML attributes from the login form
 * Updated for Jakarta Servlet API (Spring Boot 3.4.1)
 */
public class SAMLAttributeAuthenticationFilter extends UsernamePasswordAuthenticationFilter {

    @Override
    protected void setDetails(HttpServletRequest request,
                              UsernamePasswordAuthenticationToken authRequest) {
        // Extract all parameters except username and password
        Map<String, String[]> parameterMap = request.getParameterMap().entrySet().stream()
                .filter(e -> !getPasswordParameter().equals(e.getKey()) &&
                        !getUsernameParameter().equals(e.getKey()))
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        Map.Entry::getValue
                ));

        // Set the parameter map as authentication details
        // This will be used by the SsoController to build SAML attributes
        authRequest.setDetails(parameterMap);
    }
}