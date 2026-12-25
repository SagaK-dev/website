package dev.webshield.core;

import dev.webshield.api.Decision;
import dev.webshield.api.WebRequest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class ClientCapacityTest {
    @TempDir Path temp;
    private final AtomicLong wall = new AtomicLong(1_700_000_000_000L);
    private final AtomicLong nanos = new AtomicLong(0);

    private Path config(String properties) throws Exception {
        Path config = temp.resolve("config.properties");
        Files.writeString(config, "log.file=" + temp.resolve("audit.jsonl")
                + "\nallowlist.file=" + temp.resolve("allow.txt")
                + "\nblacklist.file=" + temp.resolve("deny.txt")
                + "\nsurge.absoluteRps=1000000\nsurge.multiplier=1000000\n" + properties);
        return config;
    }

    private WebRequest request(String ip) {
        return new WebRequest(ip, "GET", "/", Map.of(), Instant.ofEpochMilli(wall.get()));
    }

    private void advance(long seconds) {
        wall.addAndGet(seconds * 1000);
        nanos.addAndGet(TimeUnit.SECONDS.toNanos(seconds));
    }

    @Test void capsNewClientsButPreservesExistingAndReclaimsExpiredState() throws Exception {
        Path config = config("burst.capacity=5\nburst.refillPerSecond=100\nquota.limit=10\n"
                + "quota.windowSeconds=2\nquota.cooldownSeconds=1\ntemporaryBlockSeconds=1\n");
        try (DefenseEngine engine = new DefenseEngine(config, 2, wall::get, nanos::get)) {
            assertTrue(engine.inspect(request("192.0.2.10")).allowed());
            assertTrue(engine.inspect(request("192.0.2.11")).allowed());
            assertEquals("CLIENT_CAPACITY", engine.inspect(request("192.0.2.12")).reason());
            assertTrue(engine.inspect(request("192.0.2.10")).allowed());
            advance(3);
            assertTrue(engine.inspect(request("192.0.2.12")).allowed());
        }
    }

    @Test void cannotEvictAnUnexpiredBlock() throws Exception {
        Path config = config("burst.capacity=1\nburst.refillPerSecond=10\nquota.limit=10\n"
                + "quota.windowSeconds=2\nquota.cooldownSeconds=1\ntemporaryBlockSeconds=60\n"
                + "violations.beforeBlock=1\n");
        try (DefenseEngine engine = new DefenseEngine(config, 1, wall::get, nanos::get)) {
            assertTrue(engine.inspect(request("192.0.2.10")).allowed());
            assertEquals("TEMPORARY_BLOCK", engine.inspect(request("192.0.2.10")).reason());
            advance(3);
            assertEquals("CLIENT_CAPACITY", engine.inspect(request("192.0.2.11")).reason());
            assertEquals("TEMPORARY_BLOCK", engine.inspect(request("192.0.2.10")).reason());
            advance(61);
            assertTrue(engine.inspect(request("192.0.2.11")).allowed());
        }
    }

    @Test void slowRefillCannotBeResetByIdleExpiry() throws Exception {
        Path config = config("burst.capacity=1\nburst.refillPerSecond=0.01\nquota.limit=10\n"
                + "quota.windowSeconds=2\nquota.cooldownSeconds=1\ntemporaryBlockSeconds=1\n");
        try (DefenseEngine engine = new DefenseEngine(config, 1, wall::get, nanos::get)) {
            assertTrue(engine.inspect(request("192.0.2.10")).allowed());
            advance(3);
            assertEquals("CLIENT_CAPACITY", engine.inspect(request("192.0.2.11")).reason());
            advance(101);
            assertTrue(engine.inspect(request("192.0.2.11")).allowed());
        }
    }

    @Test void expiryCannotRemoveAnInFlightClient() throws Exception {
        Path config = config("burst.capacity=5\nburst.refillPerSecond=100\nquota.limit=10\n"
                + "quota.windowSeconds=2\nquota.cooldownSeconds=1\ntemporaryBlockSeconds=1\n");
        var entered = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var workerClockCalls = new AtomicInteger();
        LongSupplier clock = () -> {
            if (Thread.currentThread().getName().equals("leased-client")
                    && workerClockCalls.incrementAndGet() == 2) {
                entered.countDown(); // inside refill(), after acquisition
                try {
                    if (!resume.await(5, TimeUnit.SECONDS)) throw new AssertionError("resume timeout");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(ex);
                }
            }
            return nanos.get();
        };
        try (DefenseEngine engine = new DefenseEngine(config, 1, wall::get, clock);
             var executor = Executors.newSingleThreadExecutor(r -> new Thread(r, "leased-client"))) {
            var pending = executor.submit(() -> engine.inspect(request("192.0.2.10")));
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                advance(3);
                assertEquals("CLIENT_CAPACITY", engine.inspect(request("192.0.2.11")).reason());
            } finally {
                resume.countDown();
            }
            assertTrue(pending.get(5, TimeUnit.SECONDS).allowed());
        }
    }

    @Test void capacityAdmissionIsAtomicWithConcurrentInProcessCalls() throws Exception {
        Path config = config("burst.capacity=5\nquota.limit=10\n");
        try (DefenseEngine engine = new DefenseEngine(config, 3, wall::get, nanos::get);
             var executor = Executors.newFixedThreadPool(4)) {
            var calls = new ArrayList<Callable<Decision>>();
            for (int i = 1; i <= 12; i++) {
                String ip = "192.0.2." + i;
                calls.add(() -> engine.inspect(request(ip)));
            }
            int accepted = 0;
            int capacityDenied = 0;
            for (var future : executor.invokeAll(calls)) {
                Decision decision = future.get();
                if (decision.allowed()) accepted++;
                else if (decision.reason().equals("CLIENT_CAPACITY")) capacityDenied++;
            }
            assertEquals(3, accepted);
            assertEquals(9, capacityDenied);
        }
    }
}
