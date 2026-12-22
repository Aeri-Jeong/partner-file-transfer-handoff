package com.safews.file.storage;

import java.io.InputStream;

/**
 * 파일 내용을 보관하는 곳. 참고 코드는 로컬 폴더(LocalFileStorage)를 쓴다.
 * 실제 저장소(NAS, 오브젝트 스토리지)가 정해지면 이 인터페이스의 구현만 바꾼다.
 *
 * key 규칙: pending/{fileId}/{임의값} · files/{fileId}/v{n} · quarantine/{fileId}/v{n}
 */
public interface FileStorage {

    /** 저장하면서 크기와 SHA-256 을 함께 계산한다. */
    StoredObject save(String key, InputStream content);

    InputStream open(String key);

    void move(String fromKey, String toKey);

    record StoredObject(String key, long sizeBytes, String sha256) {}
}
