package dev.webdefense.core;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Numeric IP address parsing only: no hostname resolution. */
public final class IpLiteral {
    private IpLiteral() {}

    public static byte[] bytes(String value) {
        if (value == null) throw new IllegalArgumentException("Missing IP address");
        String ip = value.trim();
        if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.substring(1, ip.length() - 1);
        if (!ip.contains(":")) {
            String[] parts = ip.split("\\.", -1);
            if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4 address");
            byte[] out = new byte[4];
            for (int i = 0; i < parts.length; i++) {
                String part = parts[i];
                if (!part.matches("0|[1-9][0-9]{0,2}")) throw new IllegalArgumentException("Invalid IPv4 address");
                int number = Integer.parseInt(part);
                if (number > 255) throw new IllegalArgumentException("Invalid IPv4 address");
                out[i] = (byte) number;
            }
            return out;
        }
        // A colon and numeric-only IPv6 syntax ensure InetAddress parses a
        // literal, not an attacker-supplied hostname.
        if (!ip.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException("Invalid IPv6 address");
        try {
            return InetAddress.getByName(ip).getAddress();
        } catch (UnknownHostException ex) {
            throw new IllegalArgumentException("Invalid IPv6 address", ex);
        }
    }

    public static String canonical(String value) {
        try {
            return InetAddress.getByAddress(bytes(value)).getHostAddress();
        } catch (UnknownHostException | IllegalArgumentException ex) {
            return null;
        }
    }
}
