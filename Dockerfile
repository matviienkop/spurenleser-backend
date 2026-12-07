FROM maven:3.9-eclipse-temurin-25@sha256:96f175708f766ea049ab6c794a85335d238894c75f8eb364bddd98086a5b7cfd AS build
WORKDIR /src
COPY pom.xml ./
COPY config ./config
COPY src ./src
RUN mvn -B -DskipTests package

FROM eclipse-temurin:25-jre-alpine@sha256:7029e62575e8abb072b5d68092bddf5544cbdb22691ad2a7c0a9390e3d58bcf9
RUN adduser -D -u 10001 tracker
WORKDIR /app
COPY --from=build /src/target/spurenleser-backend-1.0.0-SNAPSHOT.jar /app/tracker-api.jar
RUN printf '#!/bin/sh\nexec java -jar /app/tracker-api.jar provision "$@"\n' > /app/tracker-admin && chmod 755 /app/tracker-admin
ENV JAVA_TOOL_OPTIONS="-Xms64m -Xmx384m -XX:MaxMetaspaceSize=192m"
USER tracker
EXPOSE 18088
CMD ["java", "-jar", "/app/tracker-api.jar"]
