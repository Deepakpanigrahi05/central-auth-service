package com.centralauth.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/** The .env file is read like application.yml does it: spring.config.import=optional:file:.env[.properties]. */
class EnvFileTest {

    @Configuration
    static class Empty {
    }

    private ConfigurableApplicationContext start(Path envFile, String... extra) {
        return new SpringApplicationBuilder(Empty.class).web(WebApplicationType.NONE)
                .properties("spring.config.import=optional:file:" + envFile.toString().replace('\\', '/') + "[.properties]",
                        "secret.used=${GOOGLE_CLIENT_SECRET:not-set}")
                .properties(extra)
                .run();
    }

    @Test
    void valuesFromDotEnvFillThePlaceholders(@TempDir Path dir) throws Exception {
        Path env = Files.writeString(dir.resolve(".env"), "# comment\nGOOGLE_CLIENT_SECRET=from-dot-env\nADMIN_EMAILS=a@x.com,b@x.com\n");

        try (ConfigurableApplicationContext app = start(env)) {
            assertThat(app.getEnvironment().getProperty("secret.used")).isEqualTo("from-dot-env");
            assertThat(app.getEnvironment().getProperty("ADMIN_EMAILS")).isEqualTo("a@x.com,b@x.com");
        }
    }

    @Test
    void realEnvironmentSettingsWinOverDotEnv(@TempDir Path dir) throws Exception {
        Path env = Files.writeString(dir.resolve(".env"), "GOOGLE_CLIENT_SECRET=from-dot-env\n");
        System.setProperty("GOOGLE_CLIENT_SECRET", "from-server");      // like an environment variable on the server
        try (ConfigurableApplicationContext app = start(env)) {
            assertThat(app.getEnvironment().getProperty("secret.used")).isEqualTo("from-server");
        } finally {
            System.clearProperty("GOOGLE_CLIENT_SECRET");
        }
    }

    @Test
    void noDotEnvFileIsFine(@TempDir Path dir) {
        try (ConfigurableApplicationContext app = start(dir.resolve(".env"))) {   // file does not exist
            assertThat(app.getEnvironment().getProperty("secret.used")).isEqualTo("not-set");
        }
    }
}
