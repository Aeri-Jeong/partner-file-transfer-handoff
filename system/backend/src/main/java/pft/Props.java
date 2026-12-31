package pft;

import org.springframework.boot.context.properties.ConfigurationProperties;
import pft.common.Audit;
import pft.common.Seal;

import java.security.PrivateKey;

/** 환경 변수 PFT_* 로 받는 설정. 예: PFT_VAULT_URL → vaultUrl */
@ConfigurationProperties(prefix = "pft")
public record Props(String role, String auditUrl, String pubIdp, String pubCore, String pubScan, String pubApproval, String pubDrm,
                    String keyPrivate, String dataDir, String wormDir, String kmsUrl, String kmsMaster, String vaultUrl,
                    String scanUrl, String viewUrl, String drmUrl, String approvalUrl, String coreUrl, String gateUrl,
                    String scannerUrl, String directoryFile, String credentialsFile, String dbUrl,
                    boolean trustProxy, boolean allowMock, boolean insecureCookie, boolean demo) {

    public static String must(String name, String value) {
        if (value == null || value.isBlank()) throw new IllegalStateException("설정 pft." + name + " 가 필요합니다");
        return value;
    }

    public Seal.Keyring keyring() {
        return new Seal.Keyring(Seal.parsePublic(must("pub-idp", pubIdp)), Seal.parsePublic(must("pub-core", pubCore)),
                Seal.parsePublic(must("pub-scan", pubScan)), Seal.parsePublic(must("pub-approval", pubApproval)),
                Seal.parsePublic(must("pub-drm", pubDrm)));
    }

    public PrivateKey privateKey() { return Seal.parsePrivate(must("key-private", keyPrivate)); }

    public Audit audit() { return new Audit(must("audit-url", auditUrl), role); }
}
