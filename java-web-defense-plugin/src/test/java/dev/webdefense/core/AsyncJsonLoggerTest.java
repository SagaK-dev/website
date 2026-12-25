package dev.webdefense.core;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class AsyncJsonLoggerTest {
    @TempDir Path temp;

    @Test void closeDrainsQueuedRecords() throws Exception {
        Path file = temp.resolve("audit.jsonl");
        DefenseMetrics metrics = new DefenseMetrics();
        try (AsyncJsonLogger logger = new AsyncJsonLogger(file, 200, metrics, true, false, "")) {
            Instant now = Instant.now();
            for (int i = 0; i < 100; i++) {
                logger.log(new RequestContext("test-" + i, now, "192.0.2.10", "GET", "/",
                        "", 0, "192.0.2.10", Map.of()), Decision.allow(1, now, false, Map.of()), 1);
            }
        }
        assertEquals(100, Files.readAllLines(file).size());
    }
}
