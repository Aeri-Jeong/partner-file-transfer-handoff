package com.safews.file.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** application.yml 의 safews.* 설정. */
@ConfigurationProperties(prefix = "safews")
public record AppProperties(Storage storage, Scan scan, OnlyOffice onlyoffice) {

    public record Storage(String root) {}

    public record Scan(boolean onWebEdit) {}

    public record OnlyOffice(
            String documentServerUrl,
            String documentServerInternalUrl,
            String fileServiceUrl,
            String jwtSecret,
            String urlSigningSecret,
            long contentUrlTtlSeconds) {

        /** 이 서버가 ONLYOFFICE에 접속할 때 쓰는 주소. */
        public String effectiveInternalUrl() {
            return (documentServerInternalUrl == null || documentServerInternalUrl.isBlank())
                    ? documentServerUrl : documentServerInternalUrl;
        }
    }
}
