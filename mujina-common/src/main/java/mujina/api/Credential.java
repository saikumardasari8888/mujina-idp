package mujina.api;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;

import java.io.Serializable;

/**
 * Represents SAML signing credentials (certificate and private key)
 */
@Getter
@NoArgsConstructor
@AllArgsConstructor
@ToString
public class Credential implements Serializable {

    private String certificate;
    private String key;
}