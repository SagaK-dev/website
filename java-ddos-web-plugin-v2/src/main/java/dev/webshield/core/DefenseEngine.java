package dev.webshield.core;

import dev.webshield.api.*;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.function.LongSupplier;

public final class DefenseEngine implements WebDefensePlugin {
    private static final int DEFAULT_MAX_TRACKED_CLIENTS = 10_000;
    private static final long SWEEP_INTERVAL_NANOS = 1_000_000_000L;

    private static final class ClientState {
        double tokens;
        long lastNanos;
        final ArrayDeque<Long> usage = new ArrayDeque<>();
        int violations;
        long blockedUntil;
        // These two fields are protected by the states monitor. The other
        // fields are protected by a client lease and the state monitor.
        int active;
        long lastIdleNanos;

        ClientState(double tokens, long nanos) {
            this.tokens = tokens;
            this.lastNanos = nanos;
            this.lastIdleNanos = nanos;
        }
    }

    private final Path configPath;
    private volatile Config cfg;
    private volatile IpPolicy policy;
    private volatile JsonAuditLogger logger;
    private final Map<String, ClientState> states = new HashMap<>();
    private final int maxTrackedClients;
    private final LongSupplier wallMillis;
    private final LongSupplier monotonicNanos;
    private long lastSweepNanos;
    private final LongAdder total = new LongAdder(), allowed = new LongAdder(),
            denied = new LongAdder(), blacklisted = new LongAdder(), rate = new LongAdder(),
            quota = new LongAdder(), surgeDenied = new LongAdder();
    private final AtomicLong second = new AtomicLong();
    private final AtomicLong currentCount = new AtomicLong();
    private volatile double currentRps, baselineRps = 1;
    private volatile long surgeUntil;

    public DefenseEngine(Path configPath) {
        this(configPath, DEFAULT_MAX_TRACKED_CLIENTS);
    }

    public DefenseEngine(Path configPath, int maxTrackedClients) {
        this(configPath, maxTrackedClients, System::currentTimeMillis, System::nanoTime);
    }

    // Deterministic clocks for the in-process regression tests.
    DefenseEngine(Path configPath, int maxTrackedClients, LongSupplier wallMillis,
                  LongSupplier monotonicNanos) {
        if (maxTrackedClients <= 0) {
            throw new IllegalArgumentException("maxTrackedClients must be positive");
        }
        this.configPath = configPath;
        this.maxTrackedClients = maxTrackedClients;
        this.wallMillis = Objects.requireNonNull(wallMillis);
        this.monotonicNanos = Objects.requireNonNull(monotonicNanos);
        this.lastSweepNanos = monotonicNanos.getAsLong();
        cfg = Config.load(configPath);
        policy = new IpPolicy(cfg);
        logger = new JsonAuditLogger(cfg.logFile());
    }

    public Decision inspect(WebRequest request) {
        total.increment();
        rollSecond();
        String ip = normalize(request.clientIp());
        long now = wallMillis.getAsLong();
        boolean surge = now < surgeUntil;
        Config current = cfg;
        IpPolicy currentPolicy = policy;
        Decision decision;
        if (currentPolicy.allowed(ip)) {
            decision = Decision.allow(Long.MAX_VALUE, surge);
        } else if (currentPolicy.denied(ip)) {
            blacklisted.increment();
            decision = Decision.deny("BLACKLIST", current.temporaryBlock().toSeconds(), surge);
        } else {
            ClientState state = acquire(ip, now, current);
            if (state == null) {
                // Do not evict a live client (which could erase quota or block
                // history) to admit an untracked request.
                decision = Decision.deny("CLIENT_CAPACITY", 1, surge);
            } else {
                try {
                    synchronized (state) {
                        decision = inspectClient(state, now, surge, current);
                    }
                } finally {
                    release(state);
                }
            }
        }
        if (decision.allowed()) allowed.increment();
        else denied.increment();
        logger.log(request, decision);
        return decision;
    }

    private ClientState acquire(String ip, long now, Config current) {
        synchronized (states) {
            long nanos = monotonicNanos.getAsLong();
            if (nanos - lastSweepNanos >= SWEEP_INTERVAL_NANOS) {
                lastSweepNanos = nanos;
                // Expiry scans are bounded in frequency and number of entries.
                Config sweepConfig = cfg;
                states.values().removeIf(s -> expired(s, now, nanos, sweepConfig));
            }
            ClientState state = states.get(ip);
            if (state == null) {
                if (states.size() >= maxTrackedClients) return null;
                state = new ClientState(current.burstCapacity(), nanos);
                states.put(ip, state);
            }
            state.active++;
            return state;
        }
    }

    private void release(ClientState state) {
        synchronized (states) {
            state.active--;
            if (state.active == 0) state.lastIdleNanos = monotonicNanos.getAsLong();
        }
    }

    private static boolean expired(ClientState state, long now, long nanos, Config current) {
        // The states monitor ensures no client can acquire an entry during
        // this check. An active lease always prevents removal.
        if (state.active != 0 || state.blockedUntil > now) return false;
        long idle = nanos - state.lastIdleNanos;
        long history = Math.max(current.rollingWindow().toNanos(),
                Math.max(current.cooldown().toNanos(), current.temporaryBlock().toNanos()));
        if (idle <= history) return false;
        Long newestUsage = state.usage.peekLast();
        if (newestUsage != null && newestUsage >= now - current.rollingWindow().toMillis()) {
            return false;
        }
        // A slow-refilling client must not regain a full bucket by expiry.
        double replenished = state.tokens + (nanos - state.lastNanos) / 1_000_000_000.0
                * current.refillPerSecond();
        return replenished >= current.burstCapacity();
    }

    private Decision inspectClient(ClientState state, long now, boolean surge, Config current) {
        if (state.blockedUntil > now) {
            return Decision.deny("TEMPORARY_BLOCK", (state.blockedUntil - now + 999) / 1000, surge);
        }
        refill(state, current);
        trim(state.usage, now - current.rollingWindow().toMillis());
        if (state.usage.size() >= current.rollingQuota()) {
            quota.increment();
            return violate(state, "ROLLING_QUOTA", current.cooldown().toSeconds(), surge, now, current);
        }
        double cost = surge ? 3.0 : 1.0;
        if (state.tokens < cost) {
            if (surge) surgeDenied.increment();
            else rate.increment();
            return violate(state, surge ? "SURGE_LIMIT" : "RATE_LIMIT",
                    Math.max(1, (long) Math.ceil((cost - state.tokens) / Math.max(.01, current.refillPerSecond()))),
                    surge, now, current);
        }
        state.tokens -= cost;
        state.usage.addLast(now);
        state.violations = Math.max(0, state.violations - 1);
        return Decision.allow(current.rollingQuota() - state.usage.size(), surge);
    }

    private Decision violate(ClientState state, String reason, long retry, boolean surge,
                             long now, Config current) {
        if (++state.violations >= current.violationThreshold()) {
            state.blockedUntil = now + current.temporaryBlock().toMillis();
            state.violations = 0;
            return Decision.deny("TEMPORARY_BLOCK", current.temporaryBlock().toSeconds(), surge);
        }
        return Decision.deny(reason, retry, surge);
    }

    private void refill(ClientState state, Config current) {
        long nanos = monotonicNanos.getAsLong();
        double dt = Math.max(0, nanos - state.lastNanos) / 1_000_000_000.0;
        state.tokens = Math.min(current.burstCapacity(), state.tokens + dt * current.refillPerSecond());
        state.lastNanos = nanos;
    }

    private void rollSecond() {
        long sec = wallMillis.getAsLong() / 1000, prev = second.get();
        if (prev == 0) {
            second.compareAndSet(0, sec);
            currentCount.incrementAndGet();
            return;
        }
        if (sec == prev) {
            currentCount.incrementAndGet();
            return;
        }
        if (second.compareAndSet(prev, sec)) {
            long count = currentCount.getAndSet(1);
            currentRps = count;
            baselineRps = baselineRps * .90 + count * .10;
            if (count >= cfg.surgeAbsoluteRps() || count > Math.max(10, baselineRps * cfg.surgeMultiplier())) {
                surgeUntil = wallMillis.getAsLong() + cfg.surgeDuration().toMillis();
            }
        }
    }

    private static void trim(ArrayDeque<Long> queue, long min) {
        while (!queue.isEmpty() && queue.peekFirst() < min) queue.removeFirst();
    }

    private static String normalize(String ip) {
        return ip == null || ip.isBlank() ? "0.0.0.0" : ip.trim();
    }

    public PluginStats stats() {
        return new PluginStats(total.sum(), allowed.sum(), denied.sum(), blacklisted.sum(), rate.sum(),
                quota.sum(), surgeDenied.sum(), wallMillis.getAsLong() < surgeUntil, currentRps, baselineRps);
    }

    public synchronized void reload() {
        Config next = Config.load(configPath);
        IpPolicy nextPolicy = new IpPolicy(next);
        JsonAuditLogger nextLogger = new JsonAuditLogger(next.logFile());
        JsonAuditLogger old = logger;
        // Serialize config changes with state expiry, so a stale request
        // snapshot cannot reclaim state using obsolete history windows.
        synchronized (states) {
            cfg = next;
            policy = nextPolicy;
            logger = nextLogger;
        }
        old.close();
    }

    public void close() { logger.close(); }
}
