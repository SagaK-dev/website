package dev.webdefense.servlet;

import org.junit.jupiter.api.Test;
import jakarta.servlet.http.HttpServletRequest;
import java.lang.reflect.Proxy;
import java.util.Collections;
import java.util.List;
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
    @Test void doesNotReadHeadersFromUntrustedPeer() {
        HttpServletRequest request = request("198.51.100.10", null);
        assertEquals("198.51.100.10", ClientIpResolver.resolve(request, trusted, "X-Forwarded-For"));
    }

    @Test void combinesHeaderLinesAndRejectsBlankForwardingElements() {
        assertEquals("198.51.100.10", ClientIpResolver.resolve(
                request("192.0.2.1", List.of("203.0.113.99", "198.51.100.10, 192.0.2.2")),
                trusted, "X-Forwarded-For"));
        assertEquals("192.0.2.1", ClientIpResolver.resolve(
                request("192.0.2.1", List.of("", "198.51.100.10")),
                trusted, "X-Forwarded-For"));
    }

    private HttpServletRequest request(String remote, List<String> headers) {
        return (HttpServletRequest) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{HttpServletRequest.class}, (p, method, args) -> switch (method.getName()) {
                    case "getRemoteAddr" -> remote;
                    case "getHeaders" -> {
                        if (headers == null) throw new AssertionError("untrusted header was read");
                        yield Collections.enumeration(headers);
                    }
                    default -> null;
                });
    }
}
