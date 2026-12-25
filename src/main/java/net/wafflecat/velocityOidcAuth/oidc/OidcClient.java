package net.wafflecat.velocityOidcAuth.oidc;

import com.nimbusds.common.contenttype.ContentType;
import com.nimbusds.jwt.JWT;
import com.nimbusds.oauth2.sdk.AuthorizationCode;
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant;
import com.nimbusds.oauth2.sdk.ErrorObject;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenErrorResponse;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.TokenResponse;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.device.DeviceAuthorizationResponse;
import com.nimbusds.oauth2.sdk.device.DeviceAuthorizationSuccessResponse;
import com.nimbusds.oauth2.sdk.device.DeviceCode;
import com.nimbusds.oauth2.sdk.device.DeviceCodeGrant;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.util.URLUtils;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser;
import com.nimbusds.openid.connect.sdk.UserInfoRequest;
import com.nimbusds.openid.connect.sdk.UserInfoResponse;
import com.nimbusds.openid.connect.sdk.UserInfoSuccessResponse;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.claims.UserInfo;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.token.OIDCTokens;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;
import net.wafflecat.velocityOidcAuth.VelocityOidcAuthPlugin;
import net.wafflecat.velocityOidcAuth.config.PluginConfig;
import org.slf4j.Logger;

import java.io.IOException;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Thin wrapper around the Nimbus OAuth2/OIDC SDK covering exactly the flow
 * this plugin needs: authorization code + PKCE, then ID token validation.
 */

public final class OidcClient {

    private final PluginConfig config;
    private final Logger logger;
    private final OIDCProviderMetadata metadata;
    private final ClientID clientId;
    private final Secret clientSecret;
    private final IDTokenValidator idTokenValidator;

    public OidcClient(VelocityOidcAuthPlugin plugin) throws IOException, com.nimbusds.oauth2.sdk.GeneralException {
        this.config = plugin.getConfig();
        this.logger = plugin.getLogger();
        this.clientId = new ClientID(config.clientId());
        this.clientSecret = config.clientSecret().isBlank() ? null : new Secret(config.clientSecret());

        Issuer issuer = new Issuer(config.issuer());
        this.metadata = OIDCProviderMetadata.resolve(issuer);

        List<JWSAlgorithm> supported = metadata.getIDTokenJWSAlgs();
        JWSAlgorithm alg;
        if (supported == null || supported.isEmpty() || supported.contains(JWSAlgorithm.RS256)) {
            alg = JWSAlgorithm.RS256;
        } else {
            alg = supported.get(0);
        }

        this.idTokenValidator = new IDTokenValidator(
                metadata.getIssuer(),
                clientId,
                alg,
                metadata.getJWKSetURI().toURL()
        );

        logger.info("Resolved OIDC provider metadata for issuer {} (authorization_endpoint={}, token_endpoint={}, device_endpoint={}, id_token_alg={})",
                issuer.getValue(), metadata.getAuthorizationEndpointURI(), metadata.getTokenEndpointURI(),
                metadata.getDeviceAuthorizationEndpointURI(), alg.getName());
    }

    public boolean supportsDeviceAuth() {
        return metadata.getDeviceAuthorizationEndpointURI() != null;
    }

    public DeviceAuthorizationSuccessResponse requestDeviceAuthorization() throws Exception {
        URI endpoint = metadata.getDeviceAuthorizationEndpointURI();
        if (endpoint == null) {
            throw new IOException("Provider does not advertise a device_authorization_endpoint");
        }
        HTTPRequest httpReq = new HTTPRequest(HTTPRequest.Method.POST, endpoint);
        httpReq.setEntityContentType(ContentType.APPLICATION_URLENCODED);
        Map<String, List<String>> body = new LinkedHashMap<>();
        body.put("scope", List.of(String.join(" ", config.scopes())));
        if (clientSecret != null) {
            httpReq.setBody(URLUtils.serializeParameters(body));
            new ClientSecretBasic(clientId, clientSecret).applyTo(httpReq);
        } else {
            body.put("client_id", List.of(clientId.getValue()));
            httpReq.setBody(URLUtils.serializeParameters(body));
        }

        DeviceAuthorizationResponse response = DeviceAuthorizationResponse.parse(httpReq.send());
        if (!response.indicatesSuccess()) {
            throw new IOException("Device authorization endpoint returned an error: "
                    + response.toErrorResponse().getErrorObject());
        }
        return response.toSuccessResponse();
    }

    public DevicePollResult pollDeviceToken(DeviceCode deviceCode) throws Exception {
        DeviceCodeGrant grant = new DeviceCodeGrant(deviceCode);
        TokenRequest tokenRequest;
        if (clientSecret != null) {
            ClientAuthentication clientAuth = new ClientSecretBasic(clientId, clientSecret);
            tokenRequest = new TokenRequest(metadata.getTokenEndpointURI(), clientAuth, grant);
        } else {
            tokenRequest = new TokenRequest(metadata.getTokenEndpointURI(), clientId, grant);
        }

        HTTPResponse httpResponse = tokenRequest.toHTTPRequest().send();
        TokenResponse tokenResponse = OIDCTokenResponseParser.parse(httpResponse);
        if (!tokenResponse.indicatesSuccess()) {
            ErrorObject err = tokenResponse.toErrorResponse().getErrorObject();
            String code = err != null && err.getCode() != null ? err.getCode() : "";
            return switch (code) {
                case "authorization_pending" -> DevicePollResult.pending();
                case "slow_down" -> DevicePollResult.slowDown();
                case "expired_token" -> DevicePollResult.expired();
                case "access_denied" -> DevicePollResult.denied();
                default -> throw new IOException("Device token endpoint returned an error: " + err);
            };
        }

        OIDCTokenResponse successResponse = (OIDCTokenResponse) tokenResponse.toSuccessResponse();
        return DevicePollResult.success(extractValidatedResult(successResponse.getOIDCTokens()));
    }

     // Builds the URL the player's browser should be sent to, and the PKCE
     // code verifier that must be supplied again during token exchange.

    public AuthorizationRequestResult buildAuthorizationRequest(State state) {
        CodeVerifier codeVerifier = new CodeVerifier();

        AuthenticationRequest request = new AuthenticationRequest.Builder(
                ResponseType.CODE,
                new Scope(config.scopes().toArray(new String[0])),
                clientId,
                URI.create(config.redirectUri().toString()))
                .endpointURI(metadata.getAuthorizationEndpointURI())
                .state(state)
                .codeChallenge(codeVerifier, CodeChallengeMethod.S256)
                .build();

        return new AuthorizationRequestResult(request.toURI(), codeVerifier);
    }

     // Exchanges an authorization code for tokens and validates the ID token.
     // Also extracts the 'groups' claim from the ID token or UserInfo endpoint.
    public ExchangeResult exchangeAndValidate(String code, String codeVerifierValue) throws Exception {
        AuthorizationCodeGrant grant = new AuthorizationCodeGrant(
                new AuthorizationCode(code),
                URI.create(config.redirectUri().toString()),
                new CodeVerifier(codeVerifierValue));

        TokenRequest tokenRequest;
        if (clientSecret != null) {
            ClientAuthentication clientAuth = new ClientSecretBasic(clientId, clientSecret);
            tokenRequest = new TokenRequest(metadata.getTokenEndpointURI(), clientAuth, grant);
        } else {
            tokenRequest = new TokenRequest(metadata.getTokenEndpointURI(), clientId, grant);
        }

        HTTPResponse httpResponse = tokenRequest.toHTTPRequest().send();
        TokenResponse tokenResponse = OIDCTokenResponseParser.parse(httpResponse);

        if (!tokenResponse.indicatesSuccess()) {
            TokenErrorResponse errorResponse = tokenResponse.toErrorResponse();
            throw new IOException("Token endpoint returned an error: " + errorResponse.getErrorObject());
        }

        OIDCTokenResponse successResponse = (OIDCTokenResponse) tokenResponse.toSuccessResponse();
        return extractValidatedResult(successResponse.getOIDCTokens());
    }

    private ExchangeResult extractValidatedResult(OIDCTokens tokens) throws Exception {
        JWT idToken = tokens.getIDToken();

        if (idToken == null) {
            throw new IOException("Token response did not include an ID token - "
                    + "make sure the 'openid' scope is requested and granted.");
        }

        // Validates issuer, audience, signature (via the provider's published
        // JWKS), and expiry/issued-at.
        IDTokenClaimsSet claims = idTokenValidator.validate(idToken, null);
        List<String> groups = extractGroups(claims.getStringListClaim("groups"));
        if (groups.isEmpty() && tokens.getBearerAccessToken() != null && metadata.getUserInfoEndpointURI() != null) {
            groups = fetchGroupsFromUserInfo(tokens.getBearerAccessToken());
        }
        return new ExchangeResult(claims, groups);
    }

    public static final class DevicePollResult {
        public enum Status { PENDING, SLOW_DOWN, EXPIRED, DENIED, SUCCESS }

        private final Status status;
        private final ExchangeResult result;

        private DevicePollResult(Status status, ExchangeResult result) {
            this.status = status;
            this.result = result;
        }

        static DevicePollResult pending() { return new DevicePollResult(Status.PENDING, null); }
        static DevicePollResult slowDown() { return new DevicePollResult(Status.SLOW_DOWN, null); }
        static DevicePollResult expired() { return new DevicePollResult(Status.EXPIRED, null); }
        static DevicePollResult denied() { return new DevicePollResult(Status.DENIED, null); }
        static DevicePollResult success(ExchangeResult result) { return new DevicePollResult(Status.SUCCESS, result); }

        public Status status() { return status; }
        public ExchangeResult result() { return result; }
    }

    private List<String> fetchGroupsFromUserInfo(com.nimbusds.oauth2.sdk.token.BearerAccessToken accessToken) {
        try {
            HTTPResponse response = new UserInfoRequest(metadata.getUserInfoEndpointURI(), accessToken)
                    .toHTTPRequest()
                    .send();
            UserInfoResponse userInfoResponse = UserInfoResponse.parse(response);
            if (!userInfoResponse.indicatesSuccess()) {
                logger.warn("UserInfo endpoint returned error: {}", userInfoResponse.toErrorResponse().getErrorObject());
                return List.of();
            }
            UserInfo userInfo = ((UserInfoSuccessResponse) userInfoResponse).getUserInfo();
            return extractGroups(userInfo.getStringListClaim("groups"));
        } catch (Exception e) {
            logger.warn("Failed to fetch groups from UserInfo endpoint: {}", e.getMessage());
            return List.of();
        }
    }

    private static List<String> extractGroups(List<String> raw) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        List<String> result = new ArrayList<>(raw.size());
        for (String g : raw) {
            if (g != null) {
                String trimmed = g.replace("\r", "").replace("\n", "").trim();
                if (!trimmed.isEmpty()) {
                    result.add(trimmed);
                }
            }
        }
        return result;
    }

    public static final class ExchangeResult {
        private final IDTokenClaimsSet claims;
        private final List<String> groups;

        ExchangeResult(IDTokenClaimsSet claims, List<String> groups) {
            this.claims = claims;
            this.groups = groups;
        }

        public IDTokenClaimsSet claims() {
            return claims;
        }

        public List<String> groups() {
            return groups;
        }
    }

    public String usernameClaim() {
        return config.usernameClaim();
    }
    public String UUIDClaim() {
        return config.UUIDClaim();
    }

    public static final class AuthorizationRequestResult {
        private final URI authorizationUri;
        private final CodeVerifier codeVerifier;

        AuthorizationRequestResult(URI authorizationUri, CodeVerifier codeVerifier) {
            this.authorizationUri = authorizationUri;
            this.codeVerifier = codeVerifier;
        }

        public URI authorizationUri() {
            return authorizationUri;
        }

        public CodeVerifier codeVerifier() {
            return codeVerifier;
        }
    }
}
