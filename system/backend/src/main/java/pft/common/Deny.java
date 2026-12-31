package pft.common;

/** 요청을 거부할 때 던진다. 상태 코드와 사유가 그대로 응답이 된다. */
public class Deny extends RuntimeException {
    public final int status;

    public Deny(int status, String message) {
        super(message);
        this.status = status;
    }
}
