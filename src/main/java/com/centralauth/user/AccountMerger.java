package com.centralauth.user;

import java.time.Instant;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Merges several users that share one email into one (used once by UserDataMigration).
 *
 * Same rule as a new login: users whose email was verified (e.g. Google) are merged,
 * and a user whose email was never verified (an email + password sign-up) loses its sign-in
 * methods and password, because whoever created it never proved they own the address.
 * If no user is verified, all of them are merged (same level of trust).
 */
public final class AccountMerger {

    public record Result(User keep, List<User> remove) {
    }

    private AccountMerger() {
    }

    public static Result merge(List<User> sameEmail) {
        List<User> trusted = sameEmail.stream().filter(User::isEmailVerified).toList();
        if (trusted.isEmpty()) trusted = sameEmail;

        Comparator<User> mostRecentlyUsed = Comparator.comparing(
                (User u) -> u.getLastLoginAt() != null ? u.getLastLoginAt() : Instant.EPOCH);
        User keep = trusted.stream().max(mostRecentlyUsed).orElseThrow();

        Set<String> roles = new HashSet<>();
        for (User other : trusted) {
            roles.addAll(other.getRoles() == null ? Set.of() : other.getRoles());
            if (other == keep) continue;
            for (LinkedIdentity identity : other.getIdentities()) {
                boolean alreadyThere = keep.getIdentities().stream().anyMatch(k ->
                        k.getProvider().equals(identity.getProvider()) && Objects.equals(k.getSubject(), identity.getSubject()));
                if (!alreadyThere) keep.getIdentities().add(identity);
            }
            if (keep.getPasswordHash() == null && other.getPasswordHash() != null) keep.setPasswordHash(other.getPasswordHash());
            if (keep.getName() == null) keep.setName(other.getName());
            if (keep.getPictureUrl() == null) keep.setPictureUrl(other.getPictureUrl());
        }
        roles.add("ROLE_USER");
        keep.setRoles(roles);

        // Earliest sign-up and latest login of everyone involved
        sameEmail.stream().map(User::getCreatedAt).filter(Objects::nonNull).min(Comparator.naturalOrder())
                .ifPresent(keep::setCreatedAt);
        sameEmail.stream().map(User::getLastLoginAt).filter(Objects::nonNull).max(Comparator.naturalOrder())
                .ifPresent(keep::setLastLoginAt);

        List<User> remove = sameEmail.stream().filter(u -> u != keep).toList();
        return new Result(keep, remove);
    }
}
