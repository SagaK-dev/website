package dev.webdefense.servlet;

import org.junit.jupiter.api.Test;
import java.util.Set;
import java.util.function.Predicate;
import static org.junit.jupiter.api.Assertions.*;

class ClientIpResolverTest {
    private final Predicate<String> trusted = Set.of("192.0.2.1", "192.0.2.2")::contains;

    @Test void ignoresForwardedHeaderFromUntrustedPeer() {
        assertEquals("198.51.100.10", ClientIpResolver.resolve("198.51.100.10", "192.0.2.1", trusted));
    }

    @Test void stopsAtFirstUntrustedHopFromActualTrustedPeer() {
        assertEquals("198.51.100.10", ClientIpResolver.resolve("192.0.2.1",
                "203.0.113.99, 198.51.100.10, 192.0.2.2", trusted));
    }

    @Test void rejectsMalformedHopWithoutLookingUpHostnames() {
        assertEquals("192.0.2.1", ClientIpResolver.resolve("192.0.2.1", "not-an-ip.example", trusted));
    }

    @Test void canonicalizesEquivalentIpv6Addresses() {
        assertEquals(ClientIpResolver.resolve("2001:db8::1", null, trusted),
                ClientIpResolver.resolve("2001:0db8:0:0:0:0:0:1", null, trusted));
    }
}
