package pft.common;

import com.fasterxml.jackson.databind.JsonNode;

import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.*;

/** 사용자·협력사 명부. 운영에서는 인사·SSO 연동으로 채운다. */
public final class Directory {
    public record Partner(String id, String name, List<String> rbsCidrs, String contractEnd) {
        public boolean inRbs(String ip) { return in(rbsCidrs, ip); }

        /** 계약 종료일 당일까지 유효. */
        public boolean contractActive() { return !LocalDate.now().isAfter(LocalDate.parse(contractEnd)); }
    }

    public record User(String id, String name, String type, String partner, List<String> roles, boolean disabled) {}

    private final List<String> internal;
    private final Map<String, Partner> partners = new LinkedHashMap<>();
    private final Map<String, User> users = new LinkedHashMap<>();

    public static Directory load(String path) {
        try {
            return parse(Files.readAllBytes(Path.of(path)));
        } catch (java.io.IOException e) {
            throw new IllegalStateException("명부 파일을 읽을 수 없음: " + path);
        }
    }

    /** 명부를 읽고 정책 위반이 있으면 거부한다. */
    public static Directory parse(byte[] json) {
        try {
            JsonNode root = Seal.JSON.readTree(json);
            Directory d = new Directory(strings(root.get("internal_cidrs")));
            for (JsonNode p : root.withArray("partners")) {
                Partner x = new Partner(p.get("id").asText(), p.path("name").asText(), strings(p.get("rbs_cidrs")), p.get("contract_end").asText());
                LocalDate.parse(x.contractEnd());
                x.rbsCidrs().forEach(c -> in(List.of(c), "127.0.0.1"));
                d.partners.put(x.id(), x);
            }
            for (JsonNode u : root.withArray("users")) {
                User x = new User(u.get("id").asText(), u.path("name").asText(), u.get("type").asText(), u.path("partner").asText(""),
                        strings(u.get("roles")), u.path("disabled").asBoolean(false));
                switch (x.type()) {
                    case "employee" -> {
                        if (!x.partner().isEmpty()) throw bad(x, "임직원에게 협력사 소속을 줄 수 없음");
                        // 직무 분리: 시스템관리와 보안감사는 같은 사람에게 주지 않는다.
                        if (x.roles().contains("sysadmin") && x.roles().contains("auditor")) throw bad(x, "시스템관리와 보안감사 겸직 불가");
                        for (String r : x.roles()) if (!r.equals("sysadmin") && !r.equals("auditor")) throw bad(x, "알 수 없는 관리 권한 " + r);
                    }
                    case "partner" -> {
                        if (!d.partners.containsKey(x.partner())) throw bad(x, "등록되지 않은 협력사 " + x.partner());
                        if (!x.roles().isEmpty()) throw bad(x, "관리 권한은 임직원에게만 줄 수 있음");
                    }
                    default -> throw bad(x, "사용자 유형은 employee 또는 partner");
                }
                if (d.users.put(x.id(), x) != null) throw bad(x, "중복된 사용자");
            }
            return d;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("명부 형식 오류: " + e.getMessage());
        }
    }

    private Directory(List<String> internal) { this.internal = internal; }

    private static IllegalArgumentException bad(User u, String why) { return new IllegalArgumentException(u.id() + ": " + why); }

    private static List<String> strings(JsonNode n) {
        List<String> out = new ArrayList<>();
        if (n != null) n.forEach(x -> out.add(x.asText()));
        return List.copyOf(out);
    }

    /** ip 가 CIDR 목록 중 하나에 속하는지. */
    static boolean in(List<String> cidrs, String ip) {
        try {
            byte[] a = InetAddress.getByName(ip).getAddress();
            for (String c : cidrs) {
                String[] p = c.split("/");
                byte[] n = InetAddress.getByName(p[0]).getAddress();
                int bits = Integer.parseInt(p[1]);
                if (n.length != a.length || bits < 0 || bits > n.length * 8) continue;
                boolean match = true;
                for (int i = 0; i < bits && match; i++) {
                    int mask = 0x80 >> (i % 8);
                    match = (a[i / 8] & mask) == (n[i / 8] & mask);
                }
                if (match) return true;
            }
            return false;
        } catch (Exception e) {
            throw new IllegalArgumentException("IP 대역 형식 오류");
        }
    }

    public Optional<User> user(String id) { return Optional.ofNullable(users.get(id)); }

    public Optional<Partner> partner(String id) { return Optional.ofNullable(partners.get(id)); }

    public Collection<User> users() { return users.values(); }

    public Collection<Partner> partners() { return partners.values(); }

    public boolean inInternal(String ip) { return safeIn(internal, ip); }

    /** 어느 협력사든 등록된 지정 장소 IP 인지. */
    public boolean inAnyRbs(String ip) { return partners.values().stream().anyMatch(p -> safeIn(p.rbsCidrs(), ip)); }

    public boolean inRbs(String partnerId, String ip) { return partner(partnerId).map(p -> safeIn(p.rbsCidrs(), ip)).orElse(false); }

    private static boolean safeIn(List<String> cidrs, String ip) {
        try {
            return in(cidrs, ip);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** 지금 이 사용자가 시스템을 쓸 수 있는지(퇴직, 계약 종료 반영). */
    public Optional<User> usable(String id) {
        User u = users.get(id);
        if (u == null || u.disabled()) return Optional.empty();
        if (u.type().equals("partner") && !partner(u.partner()).map(Partner::contractActive).orElse(false)) return Optional.empty();
        return Optional.of(u);
    }
}
