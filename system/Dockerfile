# 화면 빌드 (Vue)
FROM node:22 AS ui
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build -- --outDir /ui

# 서버 빌드 (Spring Boot)
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY backend/pom.xml ./
RUN mvn -q -B dependency:go-offline
COPY backend/src ./src
COPY --from=ui /ui ./src/main/resources/static
RUN mvn -q -B -DskipTests package

# 실행: 셸도 패키지 관리자도 없는 이미지, 루트가 아닌 사용자
FROM gcr.io/distroless/java21-debian12:nonroot
COPY --from=build /src/target/pft.jar /pft.jar
USER 65532:65532
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=70", "-jar", "/pft.jar"]
