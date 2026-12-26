package dev.upgradelens.client;

/**
 * The two runtime products supported by UpgradeLens in v1.
 */
public enum EolProduct {
    JAVA("java"),
    SPRING_BOOT("spring-boot");

    private final String id;

    EolProduct(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }
}
