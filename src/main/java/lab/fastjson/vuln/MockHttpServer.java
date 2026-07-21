package lab.fastjson.vuln;

import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Mock HTTP Server - 用于演示 HTTP 协议数据外带攻击
 * 接收来自 Gadget 的 HTTP 请求并记录日志
 */
public class MockHttpServer {
    private static final CopyOnWriteArrayList<String> LOGS = new CopyOnWriteArrayList<>();

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(System.getenv().getOrDefault("MOCK_PORT", "9090"));
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getQuery();
            String timestamp = Instant.now().toString();

            String logEntry = String.format("[%s] %s %s", timestamp, path, query);
            LOGS.add(logEntry);

            // 记录到文件
            try (PrintWriter pw = new PrintWriter(new FileWriter("/tmp/fastjson-http-exfil.log", true))) {
                pw.println(logEntry);
                pw.flush();
            } catch (Exception e) {
                // ignore
            }

            // 返回 200 OK
            String response = "OK";
            exchange.sendResponseHeaders(200, response.length());
            OutputStream os = exchange.getResponseBody();
            os.write(response.getBytes(StandardCharsets.UTF_8));
            os.close();

            System.out.println(logEntry);
        });

        server.setExecutor(null);
        server.start();
        System.out.println("[MockHttpServer] Listening on port " + port);
        System.out.println("[MockHttpServer] Logs saved to /tmp/fastjson-http-exfil.log");
    }

    public static java.util.List<String> getLogs() {
        return LOGS;
    }
}
