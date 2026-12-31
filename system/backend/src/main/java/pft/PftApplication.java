package pft;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.context.annotation.Bean;
import pft.common.Seal;
import pft.portal.PortalController;

import java.security.KeyPair;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 방 하나를 실행한다: java -jar pft.jar <audit|kms|vault|scan|view|drm|approval|core|gate|portal>
 * 그 밖에: keygen(서명 열쇠 생성), hash(비밀번호 해시), devstack(모든 방을 한 번에 띄우는 시연용).
 * 설정은 환경 변수 PFT_* 로 받는다. 필요한 값이 없으면 시작하지 않는다.
 */
@SpringBootApplication(exclude = DataSourceAutoConfiguration.class)
@ConfigurationPropertiesScan
public class PftApplication {
    static final List<String> ROLES = List.of("audit", "kms", "vault", "scan", "view", "drm", "approval", "core", "gate", "portal");

    /** 방 사이를 오가는 JSON 은 snake_case 로 통일한다. */
    @Bean
    Jackson2ObjectMapperBuilder jackson() {
        return new Jackson2ObjectMapperBuilder().propertyNamingStrategy(com.fasterxml.jackson.databind.PropertyNamingStrategies.SNAKE_CASE);
    }

    /** 방마다 달라지는 Spring 설정. */
    static Map<String, Object> roleProps(String role) {
        Map<String, Object> m = new HashMap<>();
        m.put("pft.role", role);
        m.put("spring.servlet.multipart.enabled", role.equals("core")); // 업로드를 해석하는 곳은 사무실뿐
        m.put("spring.web.resources.add-mappings", role.equals("portal")); // 화면 파일을 내주는 곳은 로비뿐
        return m;
    }

    public static void main(String[] args) {
        System.setOut(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true, java.nio.charset.StandardCharsets.UTF_8));
        String cmd = args.length > 0 ? args[0] : System.getenv().getOrDefault("PFT_ROLE", "");
        switch (cmd) {
            case "keygen" -> {
                for (String n : List.of("IDP", "CORE", "SCAN", "APPROVAL", "DRM")) {
                    KeyPair k = Seal.newKey();
                    System.out.printf("%s_PRIVATE=%s%nPFT_PUB_%s=%s%n", n, Seal.encode(k.getPrivate()), n, Seal.encode(k.getPublic()));
                }
            }
            case "hash" -> System.out.println(PortalController.hashPassword(System.getenv("PASSWORD")));
            case "devstack" -> DevStack.main();
            default -> {
                if (!ROLES.contains(cmd)) {
                    System.err.println("사용법: pft <" + String.join("|", ROLES) + "|keygen|hash|devstack>");
                    System.exit(2);
                }
                SpringApplication app = new SpringApplication(PftApplication.class);
                app.setDefaultProperties(roleProps(cmd));
                app.run();
            }
        }
    }
}
