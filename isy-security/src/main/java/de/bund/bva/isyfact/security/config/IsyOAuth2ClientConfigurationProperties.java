package de.bund.bva.isyfact.security.config;

import java.util.HashMap;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;
import org.springframework.validation.annotation.Validated;

/**
 * Provides additional (custom) properties to clients defined in {@link OAuth2ClientProperties}. Native support might be added
 * to Spring Security in the <a href="https://github.com/spring-projects/spring-security/issues/9669">future</a>.
 */
@Validated
public class IsyOAuth2ClientConfigurationProperties implements InitializingBean {

    /** Logger. */
    private static final Logger LOG = LoggerFactory.getLogger(IsyOAuth2ClientConfigurationProperties.class);

    /** Spring's OAuth 2.0 client properties for validating registration IDs. */
    @Nullable
    private final OAuth2ClientProperties springOAuth2ClientProperties;

    /**
     * Additional properties for Spring OAuth 2.0 client registrations.
     * The registrationId (String key of the Map) must match the registrationId in the corresponding Spring OAuth 2.0 client properties.
     */
    private final Map<String, AdditionalRegistrationProperties> registration = new HashMap<>();

    /** Configurable header name for 2FA. */
    private String bhknzHeaderName = "x-client-cert-bhknz";

    /** Organisational Unit used in conjunction with bhknz to form the value for bhknzHeaderName. */
    private String defaultCertificateOu;

    public IsyOAuth2ClientConfigurationProperties(@Nullable OAuth2ClientProperties springOAuth2ClientProperties) {
        this.springOAuth2ClientProperties = springOAuth2ClientProperties;
    }

    public Map<String, AdditionalRegistrationProperties> getRegistration() {
        return registration;
    }

    public String getBhknzHeaderName() {
        return bhknzHeaderName;
    }

    public void setBhknzHeaderName(String bhknzHeaderName) {
        this.bhknzHeaderName = bhknzHeaderName;
    }

    public String getDefaultCertificateOu() {
        return defaultCertificateOu;
    }

    public void setDefaultCertificateOu(String defaultCertificateOu) {
        this.defaultCertificateOu = defaultCertificateOu;
    }

    @Override
    public void afterPropertiesSet() {
        if (springOAuth2ClientProperties != null) {
            // verify that registration IDs match those in Spring if there are configured OAuth 2.0 Client Registrations
            getRegistration().keySet().forEach(key -> {
                if (!springOAuth2ClientProperties.getRegistration().containsKey(key)) {
                    throw new IllegalStateException(
                            "A Spring ClientRegistration with the same ID must be registered, ID: %s".formatted(key));
                }
            });
        }

        getRegistration().forEach((registrationId, value) -> {
            if (value.getBhknz() == null) {
                return;
            }
            if (!isPasswordGrant(registrationId)) {
                LOG.warn("The configured BHKNZ is ignored for client with registrationId: {}.", registrationId);
            } else if (!StringUtils.hasText(getDefaultCertificateOu())) {
                throw new IllegalStateException("Default certificate OU must not be empty when any BHKNZ is set.");
            }
        });
    }

    /**
     * Checks whether the Spring client registration with the given ID uses the password grant type.
     *
     * @param registrationId the client registration ID
     * @return true if the grant type is password, otherwise false
     */
    private boolean isPasswordGrant(String registrationId) {
        OAuth2ClientProperties.Registration springRegistration = springOAuth2ClientProperties == null
                ? null : springOAuth2ClientProperties.getRegistration().get(registrationId);
        return springRegistration != null && "password".equals(springRegistration.getAuthorizationGrantType());
    }

    /**
     * Additional (custom) properties for a single client registration.
     */
    @Validated
    public static class AdditionalRegistrationProperties {

        /** The resource owner's username (optional). */
        @Nullable
        private String username;

        /** The resource owner's password (optional). */
        @Nullable
        private String password;

        /** The BHKNZ to send as part of the authentication request (optional, only for grant type password). */
        @Nullable
        private String bhknz;

        @Nullable
        public String getUsername() {
            return username;
        }

        public void setUsername(@Nullable String username) {
            this.username = username;
        }

        @Nullable
        public String getPassword() {
            return password;
        }

        public void setPassword(@Nullable String password) {
            this.password = password;
        }

        @Nullable
        public String getBhknz() {
            return bhknz;
        }

        public void setBhknz(@Nullable String bhknz) {
            this.bhknz = bhknz;
        }

    }

}
