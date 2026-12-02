package com.zymlabs.keycloak.cloudflare.turnstileprovider;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticatorConfigModel;

import java.util.Arrays;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Shared utility class for Turnstile validation logic used across different authenticator types.
 * Extracts common validation code to avoid duplication between login and registration implementations.
 */
public class CloudflareTurnstileValidator {

    private static final Logger logger = Logger.getLogger(CloudflareTurnstileValidator.class);
    private static final Pattern VALID_ACTION = Pattern.compile("[A-Za-z0-9_-]{1,32}");

    /**
     * Validation result containing success status and optional error information.
     */
    public static class ValidationResult {
        private final boolean success;
        private final String errorCode;
        private final String errorMessage;
        private final CloudflareTurnstileService.TurnstileVerificationResult verificationResult;

        public ValidationResult(boolean success, String errorCode, String errorMessage,
                                CloudflareTurnstileService.TurnstileVerificationResult verificationResult) {
            this.success = success;
            this.errorCode = errorCode;
            this.errorMessage = errorMessage;
            this.verificationResult = verificationResult;
        }

        public static ValidationResult success(CloudflareTurnstileService.TurnstileVerificationResult result) {
            return new ValidationResult(true, null, null, result);
        }

        public static ValidationResult failure(String errorCode, String errorMessage) {
            return new ValidationResult(false, errorCode, errorMessage, null);
        }

        public boolean isSuccess() {
            return success;
        }

        public String getErrorCode() {
            return errorCode;
        }

        public String getErrorMessage() {
            return errorMessage;
        }

        public CloudflareTurnstileService.TurnstileVerificationResult getVerificationResult() {
            return verificationResult;
        }
    }

    /**
     * Checks if an IP address should skip Turnstile verification based on allowlist.
     *
     * @param ipAddress IP address to check
     * @param ipAllowlist Comma-separated list of IPs/CIDRs
     * @return true if IP is in allowlist and should skip verification
     */
    public static boolean isIpAllowed(String ipAddress, String ipAllowlist) {
        if (ipAllowlist == null || ipAllowlist.trim().isEmpty()) {
            return false;
        }

        try {
            boolean isAllowed = IpAddressUtils.isIpInList(ipAddress, ipAllowlist);
            if (isAllowed) {
                logger.debugf("IP %s is in allowlist, skipping Turnstile verification", ipAddress);
            }
            return isAllowed;
        } catch (Exception e) {
            logger.warn("Error checking IP allowlist", e);
            return false;
        }
    }

    /**
     * Checks if an IP address should be immediately blocked based on blocklist.
     *
     * @param ipAddress IP address to check
     * @param ipBlocklist Comma-separated list of IPs/CIDRs
     * @return true if IP is in blocklist and should be blocked
     */
    public static boolean isIpBlocked(String ipAddress, String ipBlocklist) {
        if (ipBlocklist == null || ipBlocklist.trim().isEmpty()) {
            return false;
        }

        try {
            boolean isBlocked = IpAddressUtils.isIpInList(ipAddress, ipBlocklist);
            if (isBlocked) {
                logger.warnf("IP %s is in blocklist, blocking access", ipAddress);
            }
            return isBlocked;
        } catch (Exception e) {
            logger.warn("Error checking IP blocklist", e);
            return false;
        }
    }

    /**
     * Validates Turnstile response token with Cloudflare API.
     *
     * @param turnstileResponse The cf-turnstile-response token from the form
     * @param ipAddress Client IP address
     * @param config Authenticator configuration containing siteKey, secretKey, etc.
     * @param service CloudflareTurnstileService instance for verification
     * @return ValidationResult containing success status and verification details
     */
    public static ValidationResult validateTurnstile(
            String turnstileResponse,
            String ipAddress,
            Map<String, String> config,
            CloudflareTurnstileService service) {

        // Extract configuration
        String ipAllowlist = config.getOrDefault(CloudflareTurnstileAuthenticator.CONFIG_IP_ALLOWLIST,
                "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128,fc00::/7,fe80::/10");
        String ipBlocklist = config.getOrDefault(CloudflareTurnstileAuthenticator.CONFIG_IP_BLOCKLIST, "");
        String failMode = config.getOrDefault(CloudflareTurnstileAuthenticator.CONFIG_FAIL_MODE, "FAIL_CLOSED");

        // Check IP blocklist first
        if (isIpBlocked(ipAddress, ipBlocklist)) {
            logger.warnf("Blocking access for IP %s (in blocklist)", ipAddress);
            return ValidationResult.failure("ip_blocked", "turnstileIpBlocked");
        }

        // Check IP allowlist and handle based on allowlistBehavior configuration
        String allowlistBehavior = config.getOrDefault(
                CloudflareTurnstileAuthenticator.CONFIG_ALLOWLIST_BEHAVIOR, "VERIFY_BUT_ALLOW");

        if (isIpAllowed(ipAddress, ipAllowlist)) {
            if ("SKIP_VERIFICATION".equals(allowlistBehavior)) {
                // SKIP_VERIFICATION mode: Don't make API call, return synthetic success
                logger.debugf("IP %s in allowlist with SKIP_VERIFICATION - bypassing Cloudflare API call", ipAddress);
                CloudflareTurnstileService.TurnstileVerificationResult allowlistResult =
                        new CloudflareTurnstileService.TurnstileVerificationResult(
                                true, null, null, null, "{\"success\":true,\"allowlist\":true}");
                return ValidationResult.success(allowlistResult);
            }
            // VERIFY_BUT_ALLOW mode: Continue to actual Cloudflare API call below
            logger.debugf("IP %s in allowlist with VERIFY_BUT_ALLOW - will verify with Cloudflare API", ipAddress);
        }

        // Verify with Cloudflare
        try {
            CloudflareTurnstileService.TurnstileVerificationResult result =
                    checkExpected(service.verify(turnstileResponse, ipAddress), config);

            if (result.isSuccess()) {
                logger.debugf("Turnstile verification successful for IP %s", ipAddress);
                return ValidationResult.success(result);
            } else {
                logger.warnf("Turnstile verification failed for IP %s: %s", ipAddress, result.getErrorCodes());
                return ValidationResult.failure("verification_failed", "turnstileVerificationFailed");
            }
        } catch (Exception e) {
            logger.error("Error during Turnstile verification", e);

            // Apply fail mode
            if ("FAIL_OPEN".equals(failMode)) {
                logger.warn("Turnstile verification error, but FAIL_OPEN mode - allowing access");
                // Create synthetic success for fail-open mode
                CloudflareTurnstileService.TurnstileVerificationResult failOpenResult =
                        new CloudflareTurnstileService.TurnstileVerificationResult(
                                true, null, null, null, "{\"success\":true,\"fail_open\":true}");
                return ValidationResult.success(failOpenResult);
            } else {
                logger.error("Turnstile verification error, FAIL_CLOSED mode - blocking access");
                return ValidationResult.failure("verification_error", "turnstileVerificationError");
            }
        }
    }

    /**
     * Cloudflare's answer, failed when it was solved on a hostname other than the expected ones
     * ({@code expectedHostnames}) or for another action ({@code expectedAction}). Unset expectations
     * check nothing. A failed answer reads like Cloudflare's own {@code success: false}, with the
     * error code {@code hostname-mismatch} or {@code action-mismatch}.
     */
    public static CloudflareTurnstileService.TurnstileVerificationResult checkExpected(
            CloudflareTurnstileService.TurnstileVerificationResult result, Map<String, String> config) {
        if (result == null || !result.isSuccess()) {
            return result;
        }
        String hostnames = config.get(CloudflareTurnstileAuthenticator.CONFIG_EXPECTED_HOSTNAMES);
        if (hostnames != null && !hostnames.isBlank() && Arrays.stream(hostnames.split(","))
                .map(String::trim)
                .noneMatch(h -> h.equalsIgnoreCase(result.getHostname()))) {
            logger.warnf("Turnstile token was solved on hostname %s, expected one of %s", result.getHostname(), hostnames);
            return mismatch(result, "hostname-mismatch");
        }
        String action = expectedAction(config);
        if (action != null && !(VALID_ACTION.matcher(action).matches() && action.equals(result.getAction()))) {
            logger.warnf("Turnstile token was solved for action %s, expected %s", result.getAction(), action);
            return mismatch(result, "action-mismatch");
        }
        return result;
    }

    /**
     * The expected action ({@code expectedAction}), trimmed; null when unset. One Cloudflare doesn't
     * allow (1-32 letters, digits, - and _) is logged and kept, so no token passes.
     */
    public static String expectedAction(Map<String, String> config) {
        String action = config.get(CloudflareTurnstileAuthenticator.CONFIG_EXPECTED_ACTION);
        if (action == null || action.isBlank()) {
            return null;
        }
        action = action.trim();
        if (!VALID_ACTION.matcher(action).matches()) {
            logger.warnf("Cloudflare Turnstile setting %s (%s) is not a valid action (1-32 letters, digits, - and _): "
                    + "every token is refused", CloudflareTurnstileAuthenticator.CONFIG_EXPECTED_ACTION, action);
        }
        return action;
    }

    private static CloudflareTurnstileService.TurnstileVerificationResult mismatch(
            CloudflareTurnstileService.TurnstileVerificationResult result, String errorCode) {
        return new CloudflareTurnstileService.TurnstileVerificationResult(false, errorCode, result.getChallengeTs(),
                result.getHostname(), result.getAction(), result.getRawResponse());
    }

    /**
     * Gets the client IP address from the authentication context.
     *
     * @param context Authentication flow context
     * @return Client IP address
     */
    public static String getClientIpAddress(AuthenticationFlowContext context) {
        return context.getConnection().getRemoteAddr();
    }

    /**
     * Gets the client IP address from the form context.
     *
     * @param context Form context
     * @return Client IP address
     */
    public static String getClientIpAddress(org.keycloak.authentication.FormContext context) {
        return context.getConnection().getRemoteAddr();
    }

    /**
     * Gets the client IP address from the validation context.
     *
     * @param context Validation context
     * @return Client IP address
     */
    public static String getClientIpAddress(org.keycloak.authentication.ValidationContext context) {
        return context.getConnection().getRemoteAddr();
    }

    /**
     * Gets configuration from authenticator config model.
     *
     * @param context Authentication flow context
     * @return Configuration map, or empty map if no config
     */
    public static Map<String, String> getConfig(AuthenticationFlowContext context) {
        // The realm's Turnstile settings, overridden by this step's own configuration
        return CloudflareTurnstileRealmSettings.effective(context.getSession(), context.getRealm(), context.getAuthenticatorConfig());
    }

}
