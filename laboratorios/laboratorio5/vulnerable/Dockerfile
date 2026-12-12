# Dockerfile intencionalmente inseguro: tag mutable, ADD, root y secretos.
FROM eclipse-temurin:latest

WORKDIR /app
ADD target/app.jar app.jar

ENV DB_PASSWORD=SuperSecret123!
ENV API_TOKEN=ghp_FAKE1234567890abcdefghijklmnopqrstuv

EXPOSE 8080
USER root

# Falta HEALTHCHECK.
CMD ["java", "-jar", "app.jar"]
