package com.centralauth.apps;

import java.util.List;

/**
 * What an admin sends to create or change an app (POST / PUT /api/admin/apps).
 * clientId is only used when creating: it can't change afterwards (apps have it in their code).
 */
public record AppRequest(String clientId,
                         String name,
                         List<String> redirectUris,
                         List<String> postLogoutRedirectUris,
                         List<String> scopes,
                         Integer accessTokenMinutes,
                         Boolean enabled) {

    public AppRequest {
        clientId = clientId == null ? "" : clientId.trim();
        name = name == null ? "" : name.trim();
        redirectUris = tidy(redirectUris);
        postLogoutRedirectUris = tidy(postLogoutRedirectUris);
        scopes = scopes == null || scopes.isEmpty() ? List.of("openid", "profile", "email") : tidy(scopes);
        accessTokenMinutes = accessTokenMinutes == null ? 30 : accessTokenMinutes;
        enabled = enabled == null || enabled;
    }

    private static List<String> tidy(List<String> values) {
        return values == null ? List.of()
                : values.stream().filter(v -> v != null && !v.isBlank()).map(String::trim).distinct().toList();
    }
}
