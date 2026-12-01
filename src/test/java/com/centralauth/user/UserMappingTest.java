package com.centralauth.user;

import org.bson.Document;
import org.junit.jupiter.api.Test;
import org.springframework.data.mongodb.core.convert.MappingMongoConverter;
import org.springframework.data.mongodb.core.convert.MongoCustomConversions;
import org.springframework.data.mongodb.core.convert.NoOpDbRefResolver;
import org.springframework.data.mongodb.core.mapping.MongoMappingContext;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** How a User is stored in MongoDB (real Spring Data mapping, no database needed). */
class UserMappingTest {

    private final MappingMongoConverter converter;

    UserMappingTest() {
        // Same setup Spring Boot uses (dates such as Instant are stored as MongoDB dates)
        MongoCustomConversions conversions = new MongoCustomConversions(List.of());
        MongoMappingContext context = new MongoMappingContext();
        context.setSimpleTypeHolder(conversions.getSimpleTypeHolder());
        context.afterPropertiesSet();
        converter = new MappingMongoConverter(NoOpDbRefResolver.INSTANCE, context);
        converter.setCustomConversions(conversions);
        converter.afterPropertiesSet();
    }

    @Test
    void storesIdentitiesButNotTheProvidersListOrNulls() {
        User user = new User();
        user.setEmail("deepak@example.com");
        user.setEmailVerified(true);
        user.setRoles(Set.of("ROLE_USER"));
        user.getIdentities().add(new LinkedIdentity("google", "kc-1", true));

        Document doc = new Document();
        converter.write(user, doc);

        assertThat(doc).containsKeys("email", "emailVerified", "identities", "roles");
        assertThat(doc).doesNotContainKeys("providers", "passwordHash");   // computed list not stored; no password → no field
        User back = converter.read(User.class, doc);
        assertThat(back.getProviders()).containsExactly("google");
        assertThat(back.getIdentities().get(0).isEmailVerified()).isTrue();
    }

    @Test
    void readsAUserInTheFormatTheMigrationWrites() {
        Document migrated = new Document("_id", new org.bson.types.ObjectId())
                .append("email", "deepak@example.com")
                .append("emailVerified", true)
                .append("roles", List.of("ROLE_USER", "ROLE_ADMIN"))
                .append("identities", List.of(new Document("provider", "google").append("subject", "kc-1")
                        .append("emailVerified", true).append("linkedAt", Date.from(Instant.now()))))
                .append("createdAt", Date.from(Instant.now()));

        User user = converter.read(User.class, migrated);

        assertThat(user.getProviders()).containsExactly("google");
        assertThat(user.getRoles()).contains("ROLE_ADMIN");
        assertThat(user.getIdentities().get(0).getLinkedAt()).isNotNull();
    }
}
