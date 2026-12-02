# ---- Build: compile the jar (GitHub Actions runs the tests before this) ----
# Runs on the builder's own processor: a jar works on amd64 and arm64 alike, so it is built once, without emulation
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -B -q dependency:go-offline          # dependencies in their own layer: faster rebuilds
COPY src ./src
RUN mvn -B -q -DskipTests package

# ---- Run: small Java 21 runtime, not as root (amd64 or arm64, whichever is being built) ----
FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system --uid 10001 app
COPY --from=build /app/target/*.jar app.jar
USER app
EXPOSE 8081
# Java uses 75% of the container's memory; restart (instead of limping on) if it runs out
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
ENTRYPOINT ["java", "-jar", "app.jar"]
