package mujina.api;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;

/**
 * Shared REST controller with common endpoints
 * Updated for Spring Boot 4.0 and Java 25
 */
public class SharedController {

    protected final Logger LOG = LoggerFactory.getLogger(getClass());
    protected SharedConfiguration configuration;

    public SharedController(SharedConfiguration configuration) {
        this.configuration = configuration;
    }

    @PostMapping("/reset")
    public void reset() {
        LOG.info("Resetting to default configuration");
        configuration.reset();
    }

    @PutMapping("/entityid")
    public void setEntityID(@RequestBody String entityID) {
        LOG.info("Request to set entityID to: {}", entityID);
        configuration.setEntityId(entityID);
    }

    @PostMapping("/signing-credential")
    public void setSigningCredential(@RequestBody Credential credential) {
        LOG.info("Request to set signing credential");
        configuration.injectCredential(credential.getCertificate(), credential.getKey());
    }

    @PutMapping("/needs-signing")
    public void setSigningNeeded(@RequestBody boolean needsSigning) {
        LOG.info("Request to set signing needed to: {}", needsSigning);
        configuration.setNeedsSigning(needsSigning);
    }

    @PutMapping("/signatureAlgorithm")
    public void setSignatureAlgorithm(@RequestBody String signatureAlgorithm) {
        LOG.info("Request to set signatureAlgorithm to: {}", signatureAlgorithm);
        configuration.setSignatureAlgorithm(signatureAlgorithm);
    }
}