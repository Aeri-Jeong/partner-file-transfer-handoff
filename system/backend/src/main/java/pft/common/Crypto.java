package pft.common;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** AES-256-GCM 암호화와 HKDF 열쇠 유도. */
public final class Crypto {
    private Crypto() {}

    /** 결과는 nonce(12바이트) + 암호문. aad 가 다르면 복호화되지 않는다. */
    public static byte[] seal(byte[] key, byte[] plain, String aad) {
        try {
            byte[] nonce = Seal.random(12);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] ct = c.doFinal(plain);
            byte[] out = Arrays.copyOf(nonce, nonce.length + ct.length);
            System.arraycopy(ct, 0, out, nonce.length, ct.length);
            return out;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] open(byte[] key, byte[] sealed, String aad) throws java.security.GeneralSecurityException {
        if (sealed.length < 12) throw new java.security.GeneralSecurityException("형식 오류");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, sealed, 0, 12));
        c.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
        return c.doFinal(sealed, 12, sealed.length - 12);
    }

    /** HKDF-SHA256 (RFC 5869), 출력 32바이트. */
    public static byte[] hkdf(byte[] secret, String info) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
            byte[] prk = m.doFinal(secret);
            m.init(new SecretKeySpec(prk, "HmacSHA256"));
            m.update(info.getBytes(StandardCharsets.UTF_8));
            m.update((byte) 1);
            return m.doFinal();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
