package dev.webdefense.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class IpListManagerTest {
    @TempDir Path temp;

    @Test void malformedReloadKeepsCompleteLastGoodSnapshot() throws Exception {
        Path allow = temp.resolve("allow"), deny = temp.resolve("deny"), trusted = temp.resolve("trusted");
        Files.writeString(allow, "192.0.2.1\n");
        Files.writeString(deny, "198.51.100.10\n198.51.100.11\n");
        Files.writeString(trusted, "203.0.113.1\n");
        IpListManager manager = new IpListManager(allow, deny, trusted, Duration.ofMinutes(1));
        Files.writeString(allow, "192.0.2.2\n");
        Files.writeString(deny, "198.51.100.10\nnot-an-ip\n198.51.100.11\n");
        Files.writeString(trusted, "203.0.113.2\n");
        manager.reloadNow();
        assertTrue(manager.isAllowed("192.0.2.1"));
        assertFalse(manager.isAllowed("192.0.2.2"));
        assertTrue(manager.isDenied("198.51.100.11"));
        assertTrue(manager.isTrustedProxy("203.0.113.1"));
        assertFalse(manager.isTrustedProxy("203.0.113.2"));
        Files.writeString(deny, "198.51.100.12\n");
        manager.reloadNow();
        assertTrue(manager.isAllowed("192.0.2.2"));
        assertTrue(manager.isDenied("198.51.100.12"));
        assertFalse(manager.isDenied("198.51.100.11"));
        assertTrue(manager.isTrustedProxy("203.0.113.2"));
    }

    @Test void rejectsMalformedInitialConfiguration() throws Exception {
        Path deny = temp.resolve("deny");
        Files.writeString(deny, "198.51.100.10\ninvalid\n");
        assertThrows(IllegalArgumentException.class, () -> new IpListManager(
                temp.resolve("allow"), deny, temp.resolve("trusted"), Duration.ofMinutes(1)));
    }

    @Test void absentOptionalFilesAndIntentionalEmptyListRemainSupported() throws Exception {
        Path deny = temp.resolve("deny");
        IpListManager manager = new IpListManager(temp.resolve("allow"), deny,
                temp.resolve("trusted"), Duration.ofMinutes(1));
        assertFalse(manager.isDenied("198.51.100.10"));
        Files.writeString(deny, "198.51.100.10\n");
        manager.reloadNow();
        assertTrue(manager.isDenied("198.51.100.10"));
        Files.writeString(deny, "");
        manager.reloadNow();
        assertFalse(manager.isDenied("198.51.100.10"));
    }
}
