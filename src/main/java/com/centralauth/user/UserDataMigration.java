package com.centralauth.user;

import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import com.mongodb.client.model.Updates;
import org.bson.Document;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.index.IndexOperations;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Runs at every startup and only changes data that still needs it (safe to run again).
 *
 *  1. Removes the old unique index on (provider, providerId).
 *  2. Converts users from the old format { provider, providerId } to { identities: [...] }.
 *     Google users count as verified (the provider signed them in); email sign-ups do not.
 *  3. Merges users that share an email into one (see AccountMerger).
 *  4. Creates the unique indexes: one user per email, one user per sign-in method.
 *  5. Removes the old "refresh_tokens" collection (refresh tokens are now handled by the authorization server).
 *  6. Removes Keycloak sign-in methods (Keycloak is no longer used). Those users sign in with Google
 *     using the same email: it is linked to them and they keep their roles.
 */
@Component
public class UserDataMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(UserDataMigration.class);

    private final MongoTemplate mongo;

    public UserDataMigration(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public void run(ApplicationArguments args) {
        dropOldIndex();
        convertOldUsers();
        mergeUsersWithSameEmail();
        createIndexes();
        removeKeycloakSignIns();
        if (mongo.collectionExists("refresh_tokens")) {
            mongo.dropCollection("refresh_tokens");
            log.info("Migration: removed the old refresh_tokens collection");
        }
    }

    private void dropOldIndex() {
        try {
            mongo.indexOps(User.class).dropIndex("provider_providerId_idx");
            log.info("Migration: removed old index provider_providerId_idx");
        } catch (Exception ignored) {
            // not there (already removed, or a new database)
        }
    }

    private void convertOldUsers() {
        MongoCollection<Document> users = mongo.getCollection(mongo.getCollectionName(User.class));
        int converted = 0;
        for (Document doc : users.find(Filters.exists("identities", false))) {
            String provider = doc.getString("provider");
            String subject = doc.getString("providerId");
            String email = doc.getString("email");
            boolean verified = provider != null && !UserService.LOCAL.equals(provider);

            List<Document> identities = new ArrayList<>();
            if (provider != null && subject != null) {
                Object linkedAt = doc.get("createdAt") != null ? doc.get("createdAt") : new Date();
                identities.add(new Document("provider", provider).append("subject", subject)
                        .append("emailVerified", verified).append("linkedAt", linkedAt));
            }

            List<org.bson.conversions.Bson> changes = new ArrayList<>(List.of(
                    Updates.set("identities", identities),
                    Updates.set("emailVerified", verified),
                    Updates.unset("provider"),
                    Updates.unset("providerId")));
            if (email != null) changes.add(Updates.set("email", email.trim().toLowerCase(Locale.ROOT)));

            users.updateOne(Filters.eq("_id", doc.get("_id")), Updates.combine(changes));
            converted++;
        }
        if (converted > 0) log.info("Migration: converted {} user(s) to the new sign-in methods format", converted);
    }

    private void mergeUsersWithSameEmail() {
        Map<String, List<User>> byEmail = mongo.findAll(User.class).stream()
                .filter(u -> u.getEmail() != null)
                .collect(Collectors.groupingBy(User::getEmail));

        byEmail.forEach((email, sameEmail) -> {
            if (sameEmail.size() < 2) return;
            AccountMerger.Result result = AccountMerger.merge(sameEmail);
            mongo.save(result.keep());
            result.remove().forEach(mongo::remove);
            log.warn("Migration: merged {} users with email {} into user {} (sign-in methods: {})",
                    sameEmail.size(), email, result.keep().getId(), result.keep().getProviders());
        });
    }

    private void removeKeycloakSignIns() {
        for (User user : mongo.findAll(User.class)) {
            if (!user.hasProvider("keycloak")) continue;
            user.getIdentities().removeIf(identity -> "keycloak".equals(identity.getProvider()));
            mongo.save(user);
            if (user.getIdentities().isEmpty()) {
                log.warn("Migration: {} only signed in with Keycloak. They can sign in with Google using this email.", user.getEmail());
            }
        }
    }

    private void createIndexes() {
        IndexOperations indexes = mongo.indexOps(User.class);
        try {
            indexes.createIndex(new Index().on("email", Sort.Direction.ASC).unique().sparse().named("email_unique"));
            indexes.createIndex(new Index().on("identities.provider", Sort.Direction.ASC)
                    .on("identities.subject", Sort.Direction.ASC).unique().sparse().named("identity_unique"));
        } catch (Exception e) {
            log.error("Migration: could not create the unique user indexes: {}", e.getMessage());
        }
    }
}
