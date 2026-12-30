package net.wafflecat.velocityOidcAuth.listener;

import com.nimbusds.oauth2.sdk.device.DeviceAuthorizationSuccessResponse;
import com.nimbusds.oauth2.sdk.device.DeviceCode;
import com.nimbusds.oauth2.sdk.id.State;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.minimessage.tag.resolver.Placeholder;
import net.wafflecat.velocityOidcAuth.VelocityOidcAuthPlugin;
import net.wafflecat.velocityOidcAuth.cache.AuthSessionCache;
import net.wafflecat.velocityOidcAuth.cache.PendingAuthorization;
import net.wafflecat.velocityOidcAuth.config.PluginConfig;
import net.wafflecat.velocityOidcAuth.database.SqlDbClient;
import net.wafflecat.velocityOidcAuth.http.CallbackHttpServer;
import net.wafflecat.velocityOidcAuth.oidc.OidcClient;
import net.wafflecat.velocityOidcAuth.util.DeviceFingerprint;
import org.slf4j.Logger;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Starts (or restarts) a login flow for a player.
 * Uses OAuth 2.0 Device Authorization Grant automatically for Bedrock (Floodgate)
 * players or when explicitly requested via /login code, and keeps the standard
 * clickable Authorization Code + PKCE link for Java Edition players.
 */
public final class AuthPromptService {

    private final ProxyServer proxyServer;
    private final PluginConfig config;
    private final OidcClient oidcClient;
    private final CallbackHttpServer callbackHttpServer;
    private final AuthSessionCache sessionCache;
    private final SqlDbClient sqlDbClient;
    private final Logger logger;

    private final ScheduledExecutorService pollExecutor = Executors.newScheduledThreadPool(2, r -> {
        Thread t = new Thread(r, "velocity-oidc-device-poll");
        t.setDaemon(true);
        return t;
    });
    private final Map<UUID, AtomicBoolean> activePolls = new ConcurrentHashMap<>();

    public AuthPromptService(VelocityOidcAuthPlugin plugin) {
        this.proxyServer = plugin.getProxyServer();
        this.config = plugin.getConfig();
        this.oidcClient = plugin.getOidcClient();
        this.callbackHttpServer = plugin.getCallbackHttpServer();
        this.sessionCache = plugin.getSessionCache();
        this.sqlDbClient = plugin.getSqlDbClient();
        this.logger = plugin.getLogger();
    }

    public static boolean isBedrockPlayer(Player player) {
        return player.getUniqueId().toString().startsWith("00000000-0000-0000-0009-")
                || player.getUsername().startsWith(".");
    }

    public void shutdown() {
        for (AtomicBoolean cancelled : activePolls.values()) {
            cancelled.set(true);
        }
        activePolls.clear();
        pollExecutor.shutdownNow();
    }

    private void cancelExistingPoll(UUID playerId) {
        AtomicBoolean previous = activePolls.remove(playerId);
        if (previous != null) {
            previous.set(true);
        }
    }

    public void promptPlayer(Player player) {
        promptPlayer(player, false);
    }

    public void promptPlayer(Player player, boolean forceDeviceCode) {
        String mcUsername = player.getUsername();
        if (sqlDbClient.GetAccountType(mcUsername) == SqlDbClient.accountType.PASSWORD) {
            if (sqlDbClient.CheckIfUserIsRegistered(mcUsername)) {
                Component message = MiniMessage.miniMessage().deserialize(config.messagePromptPassLogin());
                logger.info("Prompting player '{}' for password login", mcUsername);
                player.sendMessage(message);
            } else {
                Component message = MiniMessage.miniMessage().deserialize(config.messagePromptPassReg());
                logger.info("Prompting player '{}' for password registration", mcUsername);
                player.sendMessage(message);
            }
            return;
        }

        if (sqlDbClient.GetAccountType(mcUsername) != SqlDbClient.accountType.OIDC) {
            return;
        }

        boolean useDeviceFlow = (forceDeviceCode || isBedrockPlayer(player)) && oidcClient.supportsDeviceAuth();
        if (useDeviceFlow) {
            if (startDeviceFlow(player)) {
                return;
            }
            logger.info("Falling back to standard browser link flow for '{}'", mcUsername);
        }
        startBrowserLinkFlow(player);
    }

    private void startBrowserLinkFlow(Player player) {
        String mcUsername = player.getUsername();
        try {
            cancelExistingPoll(player.getUniqueId());
            State state = new State();
            OidcClient.AuthorizationRequestResult authRequest = oidcClient.buildAuthorizationRequest(state);

            String fingerprint = DeviceFingerprint.compute(player);
            sessionCache.putPending(new PendingAuthorization(
                    state.getValue(),
                    authRequest.codeVerifier().getValue(),
                    mcUsername,
                    player.getUniqueId(),
                    fingerprint));

            String url = authRequest.authorizationUri().toString();
            Component message = MiniMessage.miniMessage().deserialize(config.messageOIDCPrompt(),
                    Placeholder.styling("login_url_click",
                            ClickEvent.openUrl(url),
                            HoverEvent.showText(MiniMessage.miniMessage().deserialize(config.messageLinkHover()))));

            logger.info("Prompting player '{}' for OIDC authentication (browser link)", mcUsername);
            player.sendMessage(message);
        } catch (Exception e) {
            logger.warn("Failed to build an OIDC authorization request for {}", mcUsername, e);
            Component message = MiniMessage.miniMessage().deserialize(config.messageAuthError(),
                    Placeholder.component("reason", Component.text("Could not reach the authentication provider")));
            player.sendMessage(message);
        }
    }

    private boolean startDeviceFlow(Player player) {
        UUID playerId = player.getUniqueId();
        String mcUsername = player.getUsername();
        try {
            cancelExistingPoll(playerId);
            DeviceAuthorizationSuccessResponse deviceResp = oidcClient.requestDeviceAuthorization();
            DeviceCode deviceCode = deviceResp.getDeviceCode();
            String userCode = deviceResp.getUserCode().getValue();
            String verifyUrl = deviceResp.getVerificationURI().toString();
            long lifetimeSeconds = deviceResp.getLifetime() > 0 ? deviceResp.getLifetime() : 300L;
            long intervalSeconds = Math.max(5L, deviceResp.getInterval());
            long deadlineMillis = System.currentTimeMillis() + (lifetimeSeconds * 1000L);
            String fingerprint = DeviceFingerprint.compute(player);

            PendingAuthorization pending = new PendingAuthorization(
                    "device-" + UUID.randomUUID(),
                    "",
                    mcUsername,
                    playerId,
                    fingerprint);

            Component urlComponent = Component.text(verifyUrl, NamedTextColor.AQUA, TextDecoration.UNDERLINED)
                    .clickEvent(ClickEvent.openUrl(
                            deviceResp.getVerificationURIComplete() != null
                                    ? deviceResp.getVerificationURIComplete().toString()
                                    : verifyUrl));

            player.sendMessage(Component.text(config.providerName() + " でログインするには、スマホや PC のブラウザで以下を開きコードを入力してください：", NamedTextColor.YELLOW));
            player.sendMessage(Component.text("URL: ", NamedTextColor.GRAY).append(urlComponent));
            player.sendMessage(Component.text("コード: ", NamedTextColor.GRAY)
                    .append(Component.text(userCode, NamedTextColor.GREEN, TextDecoration.BOLD)));
            player.sendMessage(Component.text("有効期限: 約" + lifetimeSeconds + "秒（完了すると自動でサーバーへ移動します）", NamedTextColor.DARK_GRAY));

            logger.info("Prompting player '{}' for OIDC authentication (device code flow, expires in {}s, interval {}s)",
                    mcUsername, lifetimeSeconds, intervalSeconds);

            AtomicBoolean cancelled = new AtomicBoolean(false);
            activePolls.put(playerId, cancelled);
            schedulePoll(pending, deviceCode, intervalSeconds, deadlineMillis, cancelled);
            return true;
        } catch (Exception e) {
            logger.warn("Failed to initiate device authorization flow for {}: {}", mcUsername, e.getMessage());
            return false;
        }
    }

    private void schedulePoll(
            PendingAuthorization pending,
            DeviceCode deviceCode,
            long intervalSeconds,
            long deadlineMillis,
            AtomicBoolean cancelled) {
        if (cancelled.get() || pollExecutor.isShutdown()) {
            return;
        }
        pollExecutor.schedule(() -> runPoll(pending, deviceCode, intervalSeconds, deadlineMillis, cancelled),
                intervalSeconds, TimeUnit.SECONDS);
    }

    private void runPoll(
            PendingAuthorization pending,
            DeviceCode deviceCode,
            long intervalSeconds,
            long deadlineMillis,
            AtomicBoolean cancelled) {
        UUID playerId = pending.minecraftUuid();
        if (cancelled.get()) {
            return;
        }
        Player online = proxyServer.getPlayer(playerId).orElse(null);
        if (online == null || !online.isActive()) {
            activePolls.remove(playerId, cancelled);
            return;
        }
        if (sessionCache.isAuthenticated(online)) {
            activePolls.remove(playerId, cancelled);
            String currentServer = online.getCurrentServer()
                    .map(sc -> sc.getServerInfo().getName())
                    .orElse("");
            if (currentServer.equals(config.limboServerName())) {
                String targetName = sessionCache.resolveTargetServer(playerId);
                if (!targetName.equals(config.limboServerName())) {
                    Optional<RegisteredServer> target = proxyServer.getServer(targetName);
                    if (target.isPresent()) {
                        online.sendMessage(MiniMessage.miniMessage().deserialize(config.messageValidSession()));
                        logger.info("Player '{}' became authenticated during device poll in limbo, forwarding to '{}'",
                                online.getUsername(), targetName);
                        online.createConnectionRequest(target.get()).connect().whenComplete((result, throwable) -> {
                            if (throwable != null) {
                                logger.warn("Failed to forward {} to {} after poll detected authentication",
                                        online.getUsername(), targetName, throwable);
                            } else if (!result.isSuccessful()) {
                                logger.warn("Forwarding {} to {} after poll detected authentication was not successful: {}",
                                        online.getUsername(), targetName, result.getReasonComponent().orElse(null));
                            }
                        });
                    } else {
                        logger.warn("Target server '{}' for '{}' does not exist", targetName, online.getUsername());
                    }
                }
            }
            return;
        }
        if (System.currentTimeMillis() >= deadlineMillis) {
            activePolls.remove(playerId, cancelled);
            online.sendMessage(Component.text("ログインコードの有効期限が切れました。/login でやり直してください。", NamedTextColor.RED));
            return;
        }

        try {
            OidcClient.DevicePollResult poll = oidcClient.pollDeviceToken(deviceCode);
            switch (poll.status()) {
                case PENDING -> schedulePoll(pending, deviceCode, intervalSeconds, deadlineMillis, cancelled);
                case SLOW_DOWN -> schedulePoll(pending, deviceCode, intervalSeconds + 5L, deadlineMillis, cancelled);
                case EXPIRED -> {
                    activePolls.remove(playerId, cancelled);
                    online.sendMessage(Component.text("ログインコードの有効期限が切れました。/login でやり直してください。", NamedTextColor.RED));
                }
                case DENIED -> {
                    activePolls.remove(playerId, cancelled);
                    online.sendMessage(Component.text("ログインがキャンセルされました。/login でやり直してください。", NamedTextColor.RED));
                }
                case SUCCESS -> {
                    activePolls.remove(playerId, cancelled);
                    callbackHttpServer.completeLogin(pending, poll.result());
                }
            }
        } catch (Exception e) {
            activePolls.remove(playerId, cancelled);
            logger.warn("Error polling device token for '{}'", pending.minecraftUsername(), e);
            online.sendMessage(Component.text("ログイン処理でエラーが発生しました。/login でやり直してください。", NamedTextColor.RED));
        }
    }
}
