package dev.webdefense.core;

import java.io.IOException;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public final class IpListManager {
    private final Path allowPath, denyPath, trustedPath;
    private final Duration reloadEvery;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private volatile Instant nextReload = Instant.EPOCH;
    private List<CidrBlock> allow = List.of(), deny = List.of(), trusted = List.of();

    public IpListManager(Path a, Path d, Path t, Duration r) {
        allowPath = a;
        denyPath = d;
        trustedPath = t;
        reloadEvery = r;
        lock.writeLock().lock();
        try {
            // Initial malformed/unreadable rules must not silently start an
            // instance with less restrictive rules than the operator intended.
            loadSnapshot();
        } catch (IOException | IllegalArgumentException ex) {
            throw new IllegalArgumentException("Unable to initialize IP lists", ex);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public boolean isAllowed(String ip) {
        reloadIfDue();
        lock.readLock().lock();
        try { return allow.stream().anyMatch(c -> c.contains(ip)); }
        finally { lock.readLock().unlock(); }
    }

    public boolean isDenied(String ip) {
        reloadIfDue();
        lock.readLock().lock();
        try { return deny.stream().anyMatch(c -> c.contains(ip)); }
        finally { lock.readLock().unlock(); }
    }

    public boolean isTrustedProxy(String ip) {
        reloadIfDue();
        lock.readLock().lock();
        try { return trusted.stream().anyMatch(c -> c.contains(ip)); }
        finally { lock.readLock().unlock(); }
    }

    public void reloadIfDue() {
        if (!Instant.now().isAfter(nextReload)) return;
        lock.writeLock().lock();
        try {
            if (Instant.now().isAfter(nextReload)) tryReload();
        } finally { lock.writeLock().unlock(); }
    }

    public void reloadNow() {
        lock.writeLock().lock();
        try { tryReload(); }
        finally { lock.writeLock().unlock(); }
    }

    private void tryReload() {
        try {
            loadSnapshot();
        } catch (IOException | IllegalArgumentException ex) {
            // Retain all previous valid lists if any rule file fails parsing.
            // Do not replace a deny/trust list with a partially read prefix.
            System.err.println("[web-defense] IP list reload rejected; retaining last valid rules: "
                    + ex.getMessage());
            nextReload = Instant.now().plus(reloadEvery);
        }
    }

    private void loadSnapshot() throws IOException {
        List<CidrBlock> nextAllow = read(allowPath);
        List<CidrBlock> nextDeny = read(denyPath);
        List<CidrBlock> nextTrusted = read(trustedPath);
        allow = nextAllow;
        deny = nextDeny;
        trusted = nextTrusted;
        nextReload = Instant.now().plus(reloadEvery);
    }

    private static List<CidrBlock> read(Path path) throws IOException {
        List<String> lines;
        try {
            lines = Files.readAllLines(path);
        } catch (NoSuchFileException ex) {
            // Missing optional files are defined as empty lists.
            return List.of();
        }
        List<CidrBlock> result = new ArrayList<>();
        for (int i = 0; i < lines.size(); i++) {
            String value = lines.get(i).strip();
            if (value.isEmpty() || value.startsWith("#")) continue;
            try {
                result.add(CidrBlock.parse(value));
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("Invalid IP rule at " + path + ":" + (i + 1), ex);
            }
        }
        return List.copyOf(result);
    }
}
