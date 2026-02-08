package mujina.idp;

import mujina.api.IdpConfiguration;
import mujina.saml.SAMLBuilder;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.metadata.*;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.credential.UsageType;
import org.opensaml.xmlsec.keyinfo.KeyInfoGenerator;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Controller for generating and serving SAML metadata
 * Updated for OpenSAML 5.x
 */
@RestController
public class MetadataController {

    private final KeyManager keyStoreManager;
    private final IdpConfiguration idpConfiguration;
    private final String idpBaseUrl;
    private final String samlBinding;
    private final Optional<Integer> entityDescriptorValidUntilMillis;

    @Autowired
    public MetadataController(
            KeyManager keyStoreManager,
            IdpConfiguration idpConfiguration,
            @Value("${idp.base_url}") String idpBaseUrl,
            @Value("${idp.saml_binding}") String samlBinding,
            @Value("${idp.entity_descriptor_valid_until_millis:#{null}}") Optional<Integer> entityDescriptorValidUntilMillis) {
        this.keyStoreManager = keyStoreManager;
        this.idpConfiguration = idpConfiguration;
        this.idpBaseUrl = idpBaseUrl;
        this.samlBinding = samlBinding;
        this.entityDescriptorValidUntilMillis = entityDescriptorValidUntilMillis;
    }

    /**
     * Generate and return SAML metadata
     */
    @GetMapping(value = "/metadata", produces = "application/xml")
    public String metadata() throws Exception {
        // Build EntityDescriptor
        EntityDescriptor entityDescriptor = SAMLBuilder.buildSAMLObject(
                EntityDescriptor.class,
                EntityDescriptor.DEFAULT_ELEMENT_NAME
        );

        entityDescriptor.setEntityID(idpConfiguration.getEntityId());
        entityDescriptor.setID(SAMLBuilder.randomSAMLId());

        // Set validity period if configured
        entityDescriptorValidUntilMillis.ifPresent(millis ->
                entityDescriptor.setValidUntil(Instant.now().plus(Duration.ofMillis(millis)))
        );

        // Build IDPSSODescriptor
        IDPSSODescriptor idpSsoDescriptor = SAMLBuilder.buildSAMLObject(
                IDPSSODescriptor.class,
                IDPSSODescriptor.DEFAULT_ELEMENT_NAME
        );

        idpSsoDescriptor.addSupportedProtocol(SAMLConstants.SAML20P_NS);

        // Add NameID formats
        NameIDFormat nameIDFormat = SAMLBuilder.buildSAMLObject(
                NameIDFormat.class,
                NameIDFormat.DEFAULT_ELEMENT_NAME
        );
        nameIDFormat.setURI("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
        idpSsoDescriptor.getNameIDFormats().add(nameIDFormat);

        // Add SingleSignOnService
        SingleSignOnService singleSignOnService = SAMLBuilder.buildSAMLObject(
                SingleSignOnService.class,
                SingleSignOnService.DEFAULT_ELEMENT_NAME
        );
        singleSignOnService.setLocation(idpBaseUrl + "/SingleSignOnService");
        singleSignOnService.setBinding(samlBinding);
        idpSsoDescriptor.getSingleSignOnServices().add(singleSignOnService);

        // Add KeyDescriptor (signing)
        Credential credential = keyStoreManager.getDefaultCredential();
        KeyDescriptor keyDescriptor = buildKeyDescriptor(credential);
        idpSsoDescriptor.getKeyDescriptors().add(keyDescriptor);

        // Add IDPSSODescriptor to EntityDescriptor
        entityDescriptor.getRoleDescriptors().add(idpSsoDescriptor);

        // Sign the metadata
        SAMLBuilder.signSAMLObject(entityDescriptor, credential);

        // Serialize to XML
        return SAMLBuilder.samlObjectToString(entityDescriptor);
    }

    /**
     * Build a KeyDescriptor for the signing credential
     */
    private KeyDescriptor buildKeyDescriptor(Credential credential) throws Exception {
        KeyDescriptor keyDescriptor = SAMLBuilder.buildSAMLObject(
                KeyDescriptor.class,
                KeyDescriptor.DEFAULT_ELEMENT_NAME
        );
        keyDescriptor.setUse(UsageType.SIGNING);

        // Generate KeyInfo
        X509KeyInfoGeneratorFactory keyInfoGeneratorFactory = new X509KeyInfoGeneratorFactory();
        keyInfoGeneratorFactory.setEmitEntityCertificate(true);
        KeyInfoGenerator keyInfoGenerator = keyInfoGeneratorFactory.newInstance();

        keyDescriptor.setKeyInfo(keyInfoGenerator.generate(credential));

        return keyDescriptor;
    }
}