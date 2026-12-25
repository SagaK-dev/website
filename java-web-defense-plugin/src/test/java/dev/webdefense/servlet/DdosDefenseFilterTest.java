package dev.webdefense.servlet;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class DdosDefenseFilterTest {
    @TempDir Path temp;

    @Test void filterAllowsAndRejectsWithoutDuplicateAsyncAccounting() throws Exception {
        Path deny = temp.resolve("deny.txt");
        Files.writeString(deny, "192.0.2.44\n");
        Path file = temp.resolve("config.properties");
        Files.writeString(file, "blacklist.path=" + deny + "\nlog.path=" + temp.resolve("audit.jsonl") + "\n");
        String previous = System.getProperty("web.defense.config");
        System.setProperty("web.defense.config", file.toString());
        DdosDefenseFilter filter = new DdosDefenseFilter();
        try {
            filter.init(null);
            AtomicInteger passed = new AtomicInteger();
            Map<String, String> headers = new HashMap<>();
            AtomicInteger status = new AtomicInteger();
            StringWriter body = new StringWriter();
            HttpServletResponse response = (HttpServletResponse) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class[]{HttpServletResponse.class}, (p, m, a) -> switch (m.getName()) {
                        case "setHeader" -> { headers.put((String) a[0], (String) a[1]); yield null; }
                        case "setStatus" -> { status.set((Integer) a[0]); yield null; }
                        case "getWriter" -> new PrintWriter(body);
                        default -> null;
                    });
            HttpServletRequest allowed = request("192.0.2.12");
            filter.doFilter(allowed, response, (r, s) -> passed.incrementAndGet());
            filter.doFilter(allowed, response, (r, s) -> passed.incrementAndGet());
            filter.doFilter(request("192.0.2.44"), response, (r, s) -> passed.incrementAndGet());
            assertEquals(2, passed.get());
            assertEquals(403, status.get());
            assertNotNull(headers.get("Retry-After"));
            assertFalse(body.toString().isBlank());
        } finally {
            filter.destroy();
            if (previous == null) System.clearProperty("web.defense.config");
            else System.setProperty("web.defense.config", previous);
        }
        // First allowed logical request and one denied logical request.
        assertEquals(2, Files.readAllLines(temp.resolve("audit.jsonl")).size());
    }

    private HttpServletRequest request(String remote) {
        Map<String, Object> attributes = new HashMap<>();
        return (HttpServletRequest) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class[]{HttpServletRequest.class}, (p, m, a) -> switch (m.getName()) {
                    case "getAttribute" -> attributes.get(a[0]);
                    case "setAttribute" -> { attributes.put((String) a[0], a[1]); yield null; }
                    case "getRemoteAddr" -> remote;
                    case "getHeader" -> null;
                    case "getRequestURI" -> "/demo";
                    case "getContextPath" -> "";
                    case "getMethod" -> "GET";
                    case "getContentLengthLong" -> 0L;
                    default -> null;
                });
    }
}
