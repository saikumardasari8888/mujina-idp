package mujina.idp;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import mujina.api.IdpConfiguration;
import mujina.saml.SAMLBuilder;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.MarshallingException;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.metadata.*;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.credential.UsageType;
import org.opensaml.xmlsec.keyinfo.KeyInfoGenerator;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Element;
import net.shibboleth.shared.xml.SerializeSupport;

import static mujina.saml.SAMLBuilder.buildSAMLObject;
import static mujina.saml.SAMLBuilder.signAssertion;

/**
 * Metadata Controller for OpenSAML 5.x migration.
 * Generates and serves SAML metadata for the IDP.
 */
@RestController
public class MetadataController {

    @Autowired
    private KeyManager keyManager;

    @Autowired
    private IdpConfiguration idpConfiguration;

    @Value("${idp.saml_binding}")
    private String samlBinding;

    @Value("${idp.entity_descriptor_valid_until_millis:#{null}}")
    private Optional<Integer> entityDescriptorValidUntilMillis;

    @GetMapping(value = "/metadata", produces = "application/xml")
    public String metadata(@Value("${idp.base_url}") String idpBaseUrl)
            throws Exception {

        EntityDescriptor entityDescriptor = buildSAMLObject(
                EntityDescriptor.class, EntityDescriptor.DEFAULT_ELEMENT_NAME);
        entityDescriptor.setEntityID(idpConfiguration.getEntityId());
        entityDescriptor.setID(SAMLBuilder.randomSAMLId());

        entityDescriptorValidUntilMillis.ifPresent(value -> {
            Instant validUntil = Instant.now().plus(Duration.ofMillis(value));
            entityDescriptor.setValidUntil(validUntil);
        });

        Credential credential = keyManager.getDefaultCredential();

        IDPSSODescriptor idpssoDescriptor = buildSAMLObject(
                IDPSSODescriptor.class, IDPSSODescriptor.DEFAULT_ELEMENT_NAME);

        NameIDFormat nameIDFormat = buildSAMLObject(
                NameIDFormat.class, NameIDFormat.DEFAULT_ELEMENT_NAME);
        nameIDFormat.setURI("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
        idpssoDescriptor.getNameIDFormats().add(nameIDFormat);

        idpssoDescriptor.addSupportedProtocol(SAMLConstants.SAML20P_NS);

        SingleSignOnService singleSignOnService = buildSAMLObject(
                SingleSignOnService.class, SingleSignOnService.DEFAULT_ELEMENT_NAME);
        singleSignOnService.setLocation(idpBaseUrl + "/SingleSignOnService");
        singleSignOnService.setBinding(samlBinding);

        idpssoDescriptor.getSingleSignOnServices().add(singleSignOnService);

        X509KeyInfoGeneratorFactory keyInfoGeneratorFactory =
                new X509KeyInfoGeneratorFactory();
        keyInfoGeneratorFactory.setEmitEntityCertificate(true);
        KeyInfoGenerator keyInfoGenerator = keyInfoGeneratorFactory.newInstance();

        KeyDescriptor encKeyDescriptor = buildSAMLObject(
                KeyDescriptor.class, KeyDescriptor.DEFAULT_ELEMENT_NAME);
        encKeyDescriptor.setUse(UsageType.SIGNING);
        encKeyDescriptor.setKeyInfo(keyInfoGenerator.generate(credential));

        idpssoDescriptor.getKeyDescriptors().add(encKeyDescriptor);
        entityDescriptor.getRoleDescriptors().add(idpssoDescriptor);

        // Sign the entity descriptor
        signAssertion(entityDescriptor, credential);

        return samlObjectToString(entityDescriptor);
    }

    /**
     * Converts a SAML object to XML string.
     */
    private String samlObjectToString(EntityDescriptor entityDescriptor)
            throws MarshallingException {
        Marshaller marshaller = XMLObjectProviderRegistrySupport
                .getMarshallerFactory()
                .getMarshaller(entityDescriptor);
        Element element = marshaller.marshall(entityDescriptor);
        return SerializeSupport.nodeToString(element);
    }
}