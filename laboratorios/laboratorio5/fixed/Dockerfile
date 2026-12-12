# Imagen fijada, usuario sin privilegios, COPY y HEALTHCHECK.
FROM eclipse-temurin:21-jre-jammy

RUN groupadd --system app && useradd --system --gid app --home-dir /app app
WORKDIR /app

COPY target/app.jar /app/app.jar

ENV DB_PASSWORD_FILE=/run/secrets/db_password
ENV API_TOKEN_FILE=/run/secrets/api_token

USER app
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["java", "-cp", "/app/app.jar", "com.devsecops.lab5.App", "--self-test"]

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
