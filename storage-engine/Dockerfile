FROM openjdk:17-jdk-slim

WORKDIR /app

COPY target/storage-engine-1.0.0.jar app.jar

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "app.jar"]
