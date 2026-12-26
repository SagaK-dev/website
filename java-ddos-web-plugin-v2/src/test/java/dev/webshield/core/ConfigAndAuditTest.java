package dev.webshield.core;

import dev.webshield.api.WebRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ConfigAndAuditTest {
    @TempDir Path temp;

    @Test void rejectsInvalidOrNonfiniteRateConfiguration() throws Exception {
        Path file = temp.resolve("webshield.properties");
        for (String invalid : new String[]{
                "burst.capacity=0", "burst.refillPerSecond=NaN",
                "burst.refillPerSecond=Infinity", "quota.limit=-1",
                "quota.windowSeconds=0", "surge.multiplier=-1",
                "violations.beforeBlock=0", "temporaryBlockSeconds=-5"}) {
            Files.writeString(file, invalid);
            assertThrows(IllegalArgumentException.class, () -> Config.load(file), invalid);
        }
        Files.writeString(file, "burst.capacity=2");
        assertEquals(2, Config.load(file).burstCapacity());
    }

    @Test void actualInspectionEmitsSingleJsonLineWithEscapedControls() throws Exception {
        Path config = temp.resolve("config.properties");
        Path log = temp.resolve("access.jsonl");
        Files.writeString(config, "log.file=" + log + "\nallowlist.file=" + temp.resolve("allow.txt")
                + "\nblacklist.file=" + temp.resolve("deny.txt") + "\n");
        try (DefenseEngine engine = new DefenseEngine(config)) {
            assertTrue(engine.inspect(new WebRequest("192.0.2.10", "GET", "/tab\tnewline\nnull" + (char) 0 + "quote\"",
                    Map.of(), Instant.now())).allowed());
        }
        var lines = Files.readAllLines(log);
        assertEquals(1, lines.size());
        String line = lines.getFirst();
        assertTrue(line.contains("/tab\\tnewline\\nnull\\u0000quote\\\""), line);
        assertFalse(line.chars().anyMatch(c -> c < 0x20), line);
    }
}
