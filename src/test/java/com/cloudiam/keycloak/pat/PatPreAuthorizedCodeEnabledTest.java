package com.cloudiam.keycloak.pat;

import com.cloudiam.keycloak.pat.config.PatConstants;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import io.restassured.response.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Duration;

import static com.cloudiam.keycloak.pat.TestConfig.getKeycloakDockerImage;
import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * With the OID4VCI pre-authorized code feature, a token obtained with a PAT could get a credential offer whose code the
 * pre-authorized_code grant turns into a token carrying all of its owner's roles, so the PAT grant must refuse every
 * exchange.
 */
@Testcontainers
class PatPreAuthorizedCodeEnabledTest {

    @Container
    private static final KeycloakContainer KEYCLOAK_CONTAINER = new KeycloakContainer(getKeycloakDockerImage())
            .withAdminUsername("admin")
            .withAdminPassword("admin")
            .withStartupTimeout(Duration.ofSeconds(300))
            .withDefaultProviderClasses()
            .withEnv("KC_FEATURES", "oid4vc-vci,oid4vc-vci-preauth-code");

    @Test
    @DisplayName("PAT exchange is refused when the pre-authorized_code feature is enabled")
    void patExchangeRefusedWhenPreAuthorizedCodeEnabled() {
        Response response = given()
                .baseUri(KEYCLOAK_CONTAINER.getAuthServerUrl())
                .formParam("grant_type", PatConstants.GRANT_TYPE)
                .formParam("client_id", "admin-cli")
                .formParam("pat", "pat_anything.anything")
                .post("/realms/master/protocol/openid-connect/token");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.jsonPath().getString("error")).isEqualTo("unsupported_grant_type");
        assertThat(response.jsonPath().getString("error_description")).contains("oid4vc-vci-preauth-code");
        assertThat(KEYCLOAK_CONTAINER.getLogs()).contains("oid4vc-vci-preauth-code experimental feature is enabled");
    }
}
