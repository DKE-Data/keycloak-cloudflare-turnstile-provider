package com.zymlabs.keycloak.cloudflare.turnstileprovider;

import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.common.ClientConnection;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.mockito.MockedConstruction;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CloudflareTurnstileFormActionTest {

    /** The registration form step with these settings. */
    private static ValidationContext registration(Map<String, String> settings) {
        ValidationContext context = mock(ValidationContext.class);
        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setParentFlow("registration-form");
        when(context.getExecution()).thenReturn(execution);
        AuthenticationFlowModel registrationFlow = new AuthenticationFlowModel();
        registrationFlow.setId("registration-form");
        RealmModel realm = mock(RealmModel.class);
        when(realm.getRegistrationFlow()).thenReturn(registrationFlow);
        when(realm.getComponentsStream(any(), any())).thenAnswer(i -> Stream.empty());
        when(context.getRealm()).thenReturn(realm);
        AuthenticatorConfigModel config = new AuthenticatorConfigModel();
        config.setConfig(new HashMap<>(settings));
        when(context.getAuthenticatorConfig()).thenReturn(config);
        ClientConnection connection = mock(ClientConnection.class);
        when(connection.getRemoteAddr()).thenReturn("8.8.8.8");
        when(context.getConnection()).thenReturn(connection);
        when(context.getEvent()).thenReturn(mock(EventBuilder.class, RETURNS_SELF));
        return context;
    }

    /** A registration submission, with Cloudflare (no network) giving this answer. */
    private static ValidationContext submitted(CloudflareTurnstileService.TurnstileVerificationResult answer) {
        ValidationContext context = registration(Map.of("siteKey", "site", "secretKey", "secret", "recordVerifications", "false",
                "expectedHostnames", "login.example.com", "expectedAction", "signup"));
        HttpRequest request = mock(HttpRequest.class);
        MultivaluedHashMap<String, String> formData = new MultivaluedHashMap<>();
        formData.putSingle("cf-turnstile-response", "token");
        when(request.getDecodedFormParameters()).thenReturn(formData);
        when(context.getHttpRequest()).thenReturn(request);

        try (MockedConstruction<CloudflareTurnstileService> ignored = mockConstruction(CloudflareTurnstileService.class,
                (service, construction) -> when(service.verify("token", "8.8.8.8")).thenReturn(answer))) {
            new CloudflareTurnstileFormAction().validate(context);
        }
        return context;
    }

    private static CloudflareTurnstileService.TurnstileVerificationResult solved(String hostname, String action) {
        return new CloudflareTurnstileService.TurnstileVerificationResult(true, null, null, hostname, action, "{\"success\":true}");
    }

    @Test
    void registrationRefusesATokenForAnotherHostnameOrAction() {
        for (ValidationContext context : List.of(submitted(solved("localhost", "signup")),
                submitted(solved("login.example.com", "login")))) {
            verify(context).validationError(any(), any());
            verify(context, never()).success();
        }
    }

    @Test
    void registrationAcceptsATokenForTheExpectedHostnameAndAction() {
        ValidationContext context = submitted(solved("login.example.com", "signup"));

        verify(context).success();
        verify(context, never()).validationError(any(), any());
    }

    @Test
    void theRegistrationWidgetCarriesTheExpectedActionTrimmed() {
        ValidationContext context = registration(Map.of("siteKey", "site", "secretKey", "secret",
                "implementationMethod", "CUSTOM_THEME", "expectedAction", " signup "));
        LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);

        new CloudflareTurnstileFormAction().buildPage(context, form);

        verify(form).setAttribute("turnstileAction", "signup");
    }
}
