package com.safews.file.onlyoffice;

import com.safews.file.config.AppProperties;
import java.security.MessageDigest;
import java.util.Base64;
import org.springframework.stereotype.Service;

/**
 * ONLYOFFICE 에 넘기는 파일 주소에 붙이는 서명.
 * 원본 경로를 주지 않고, 특정 버전만 짧은 시간 동안 받을 수 있는 주소를 만든다.
 */
@Service
public class SignedUrlService {

    private final AppProperties.OnlyOffice props;

    public SignedUrlService(AppProperties props) {
        this.props = props.onlyoffice();
    }

    public String contentUrl(Long versionId) {
        long exp = System.currentTimeMillis() / 1000 + props.contentUrlTtlSeconds();
        return props.fileServiceUrl() + "/api/file/onlyoffice/content?versionId=" + versionId
                + "&exp=" + exp + "&sig=" + sign(versionId, exp);
    }

    public boolean isValid(Long versionId, long exp, String sig) {
        if (exp < System.currentTimeMillis() / 1000 || sig == null) {
            return false;
        }
        return MessageDigest.isEqual(sign(versionId, exp).getBytes(), sig.getBytes());
    }

    private String sign(Long versionId, long exp) {
        try {
            byte[] mac = JwtHs256.hmac("content:" + versionId + ":" + exp, props.urlSigningSecret());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
