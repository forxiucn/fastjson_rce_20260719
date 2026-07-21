package lab.fastjson.vuln;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Instant;

/**
 * 演示用 RCE Gadget。
 *
 * 这个类模拟了一个"看似无害"的 JavaBean：只有 getter/setter，但 setter 中
 * 有副作用（写文件 + 执行命令）。Fastjson 在反序列化时遇到 @type 字段会解析
 * 该类名并实例化对象，随后通过 setter 绑定 JSON 中的属性值 —— 这正是
 * Fastjson AutoType 漏洞的核心攻击链。
 *
 * 注意：这只是一个教学用 gadget，不会执行任意用户输入的命令。
 */
public class DemoRceGadget {
    private String markerPath;
    private String command;
    private String logPath;

    public String getMarkerPath() {
        return markerPath;
    }

    public void setMarkerPath(String markerPath) {
        this.markerPath = markerPath;
        writeMarker(markerPath);
    }

    public String getCommand() {
        return command;
    }

    public void setCommand(String command) {
        this.command = command;
        executeCommand(command);
    }

    public String getLogPath() {
        return logPath;
    }

    public void setLogPath(String logPath) {
        this.logPath = logPath;
        appendLog(logPath);
    }

    private void writeMarker(String path) {
        if (path == null || !path.endsWith(".txt")) {
            throw new IllegalArgumentException("Invalid marker path");
        }
        try {
            String content = String.format(
                "[%s] Fastjson AutoType RCE Lab triggered by attacker!\n" +
                "Host: %s\n" +
                "User: %s\n" +
                "CWD: %s\n" +
                "PID: %s\n",
                Instant.now(),
                System.getenv().containsKey("HOSTNAME") ? System.getenv("HOSTNAME") : "unknown",
                System.getProperty("user.name"),
                System.getProperty("user.dir"),
                ManagementFactory.getRuntimeMXBean().getName().split("@")[0]
            );
            Files.write(Paths.get(path), content.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("Unable to write marker", e);
        }
    }

    private void executeCommand(String cmd) {
        if (cmd == null || cmd.isEmpty()) {
            return;
        }
        // 仅允许执行预定义的安全命令，用于演示目的
        String[] safeCommands = {"id", "whoami", "hostname", "date", "uname -a"};
        boolean isAllowed = false;
        for (String c : safeCommands) {
            if (c.equals(cmd.trim())) {
                isAllowed = true;
                break;
            }
        }
        if (!isAllowed) {
            throw new SecurityException("Lab only allows: " + String.join(", ", safeCommands));
        }

        try {
            ProcessBuilder pb = new ProcessBuilder("/bin/sh", "-c", cmd);
            pb.directory(new File("/tmp"));
            pb.redirectErrorStream(true);
            Process process = pb.start();

            BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8)
            );
            StringBuilder result = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                if (result.length() > 0) result.append("\n");
                result.append(line);
            }
            reader.close();
            process.waitFor();

            // 将命令输出追加到 marker 文件
            try (PrintWriter pw = new PrintWriter(new FileWriter("/tmp/fastjson-rce-marker.txt", true))) {
                pw.println("[CMD_RESULT] " + cmd + " => " + result.toString());
            }
        } catch (Exception e) {
            throw new IllegalStateException("Command execution failed", e);
        }
    }

    private void appendLog(String path) {
        if (path == null || !path.endsWith(".log")) {
            return;
        }
        try (PrintWriter pw = new PrintWriter(new FileWriter(path, true))) {
            pw.printf("[%s] Log endpoint accessed via setter side effect%n", Instant.now());
            pw.printf("  markerPath=%s%n", markerPath);
            pw.printf("  command=%s%n", command);
            pw.flush();
        } catch (Exception e) {
            // 日志写入失败不应影响主流程
        }
    }

    @Override
    public String toString() {
        return "DemoRceGadget{markerPath='" + markerPath + "', command='" + command + "', logPath='" + logPath + "'}";
    }
}
