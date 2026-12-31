package pft;

import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import pft.common.Seal;
import pft.portal.PortalController;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.*;

/** 모든 방을 한 프로세스에 띄운다. 시연과 통합 시험에만 쓴다. 방마다 별도 포트와 별도 열쇠를 갖는다. */
public final class DevStack implements AutoCloseable {
    public static final String PASSWORD = "dev-password";
    public static final String TOTP_SECRET = "JBSWY3DPEHPK3PXP";

    public final Map<String, String> url = new LinkedHashMap<>();
    /** 시험에서 "이 방이 뚫렸다"를 재현할 때 쓰는 개인키. */
    public final KeyPair idp = Seal.newKey(), core = Seal.newKey(), scan = Seal.newKey(), approval = Seal.newKey(), drm = Seal.newKey();
    public final Path dataDir;
    private final List<ConfigurableApplicationContext> contexts = new ArrayList<>();
    private final Map<String, Object> common = new HashMap<>();

    public DevStack(Path dataDir, String directoryJson, int portalPort, int gatePort) throws IOException {
        this.dataDir = dataDir;
        Path dirFile = dataDir.resolve("directory.json"), credFile = dataDir.resolve("credentials.json");
        Files.writeString(dirFile, directoryJson);
        String hash = PortalController.hashPassword(PASSWORD);
        Map<String, Object> creds = new LinkedHashMap<>();
        for (var u : pft.common.Directory.parse(directoryJson.getBytes(java.nio.charset.StandardCharsets.UTF_8)).users())
            creds.put(u.id(), Map.of("hash", hash, "totp", TOTP_SECRET));
        Files.write(credFile, Seal.JSON.writeValueAsBytes(creds));

        common.put("pft.pub-idp", Seal.encode(idp.getPublic()));
        common.put("pft.pub-core", Seal.encode(core.getPublic()));
        common.put("pft.pub-scan", Seal.encode(scan.getPublic()));
        common.put("pft.pub-approval", Seal.encode(approval.getPublic()));
        common.put("pft.pub-drm", Seal.encode(drm.getPublic()));
        common.put("pft.trust-proxy", true);
        common.put("pft.allow-mock", true);
        common.put("pft.insecure-cookie", true);
        common.put("pft.demo", true);
        common.put("pft.directory-file", dirFile.toString());
        common.put("pft.credentials-file", credFile.toString());

        start("audit", 0, Map.of("pft.data-dir", dataDir.resolve("audit").toString(), "pft.worm-dir", dataDir.resolve("worm").toString()));
        common.put("pft.audit-url", url.get("audit"));
        start("kms", 0, Map.of("pft.kms-master", Base64.getEncoder().encodeToString(Seal.random(32))));
        start("vault", 0, Map.of("pft.data-dir", dataDir.resolve("vault").toString(), "pft.kms-url", url.get("kms")));
        common.put("pft.vault-url", url.get("vault"));
        start("scan", 0, Map.of("pft.key-private", Seal.encode(scan.getPrivate())));
        start("view", 0, Map.of());
        start("drm", 0, Map.of("pft.key-private", Seal.encode(drm.getPrivate())));
        start("approval", 0, Map.of("pft.key-private", Seal.encode(approval.getPrivate())));
        start("core", 0, Map.of("pft.key-private", Seal.encode(core.getPrivate()), "pft.db-url", "jdbc:h2:file:" + dataDir.resolve("core").toAbsolutePath(),
                "pft.scan-url", url.get("scan"), "pft.view-url", url.get("view"), "pft.drm-url", url.get("drm"), "pft.approval-url", url.get("approval")));
        common.put("pft.core-url", url.get("core"));
        start("gate", gatePort, Map.of());
        start("portal", portalPort, Map.of("pft.key-private", Seal.encode(idp.getPrivate()), "pft.gate-url", url.get("gate").replace("127.0.0.1", "localhost")));
    }

    private void start(String role, int port, Map<String, Object> extra) {
        Map<String, Object> props = new HashMap<>(common);
        props.putAll(PftApplication.roleProps(role));
        props.putAll(extra);
        props.put("server.port", port);
        props.put("server.address", "127.0.0.1");
        ConfigurableApplicationContext ctx = new SpringApplicationBuilder(PftApplication.class).properties(props).run();
        contexts.add(ctx);
        url.put(role, "http://127.0.0.1:" + ((ServletWebServerApplicationContext) ctx).getWebServer().getPort());
    }

    @Override
    public void close() {
        for (int i = contexts.size() - 1; i >= 0; i--) contexts.get(i).close();
    }

    static final String DEMO_DIRECTORY = """
            {"internal_cidrs":["127.0.0.0/8"],
             "partners":[{"id":"alpha","name":"알파설비","rbs_cidrs":["127.0.0.0/8"],"contract_end":"2099-12-31"},
                         {"id":"beta","name":"베타장비","rbs_cidrs":["127.0.0.0/8"],"contract_end":"2099-12-31"}],
             "users":[{"id":"owner","name":"김소유 (설비기술팀)","type":"employee"},
                      {"id":"boss","name":"박결재 (팀장)","type":"employee"},
                      {"id":"auditor","name":"이감사 (보안팀)","type":"employee","roles":["auditor"]},
                      {"id":"akim","name":"김알파","type":"partner","partner":"alpha"},
                      {"id":"bpark","name":"박베타","type":"partner","partner":"beta"}]}""";

    static void main() {
        try {
            Path dir = Files.createTempDirectory("pft-demo-");
            DevStack s = new DevStack(dir, DEMO_DIRECTORY, 8080, 8090);
            System.out.printf("%n시연용 실행 (운영 사용 금지)%n  화면   http://localhost:8080%n  반출구 %s%n  자료   %s%n  비밀번호는 모든 계정이 %s%n%n",
                    s.url.get("gate").replace("127.0.0.1", "localhost"), dir, PASSWORD);
            Thread.currentThread().join();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
