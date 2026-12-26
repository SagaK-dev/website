package dev.webdefense.core;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class IpLiteralTest {
    @Test void rejectsHostnamesAndAmbiguousIpv4Forms() {
        for (String value : new String[]{"localhost", "127.1", "127.0.0.01", "256.0.0.1", "", "bad:example"}) {
            assertNull(IpLiteral.canonical(value));
        }
        assertThrows(IllegalArgumentException.class, () -> CidrBlock.parse("localhost"));
        assertFalse(CidrBlock.parse("127.0.0.1").contains("localhost"));
    }

    @Test void matchesNumericIpv4AndIpv6Cidrs() {
        assertTrue(CidrBlock.parse("192.0.2.0/24").contains("192.0.2.12"));
        assertFalse(CidrBlock.parse("192.0.2.0/24").contains("192.0.3.12"));
        assertTrue(CidrBlock.parse("2001:db8::/32").contains("2001:db8::15"));
        assertFalse(CidrBlock.parse("2001:db8::/32").contains("2001:db9::15"));
    }
}
