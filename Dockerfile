# Base images are pinned by digest, so every build uses exactly the image recorded here. The tag
# is kept for readability; Docker uses the digest. Dependabot opens a pull request when the
# publisher rebuilds the tag (for example with a Java security patch), and CI tests it.

# Stage 1: compile the Spring Boot application with the Java version declared in pom.xml.
FROM eclipse-temurin:21-jdk-jammy@sha256:22f88be5b263ffcbe2e2d70eeea13478a6010736146194f0bfb7f68d91d5bbf1 AS build

# Keep all build files in an isolated directory inside the image.
WORKDIR /build

# Build with the Maven wrapper, so the image and CI use the Maven version set in
# .mvn/wrapper/maven-wrapper.properties. Copy the wrapper, descriptor and source.
COPY mvnw ./
COPY .mvn ./.mvn
COPY pom.xml ./
COPY src ./src

# Cache Maven and its downloads between image builds without including them in the final image.
RUN --mount=type=cache,target=/root/.m2 sh ./mvnw -B -q clean package -DskipTests

# Stage 2: run only the packaged application with a smaller Java runtime image.
FROM eclipse-temurin:21-jre-jammy@sha256:c49679030e6d840bd2ec87f6f0fe4bef44f788db4b80128c2b09f71563aa1a7f

# Run the API as an unprivileged user instead of root.
RUN groupadd --system spring && useradd --system --gid spring spring
WORKDIR /app

# Copy only the executable JAR from the build stage; Maven and source code are excluded.
COPY --from=build /build/target/*.jar app.jar

USER spring
EXPOSE 8083

# Start Spring Boot. Database settings continue to come from environment variables.
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
