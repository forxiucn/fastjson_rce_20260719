package lab.fastjson.web;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.parser.Feature;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
public class ParseController {
    private static final String MARKER = "/tmp/fastjson-rce-marker.txt";

    @PostMapping(path = "/parse", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> parse(@RequestBody String body) {
        // 显式启用 SupportAutoType —— 这正是 Fastjson AutoType RCE 漏洞的核心前提
        Object parsed = JSON.parseObject(body, Object.class, Feature.SupportAutoType);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("parsedType", parsed == null ? null : parsed.getClass().getName());
        result.put("parsed", String.valueOf(parsed));
        result.put("marker", marker());
        return result;
    }

    @GetMapping(path = "/marker", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> marker() {
        Map<String, Object> result = new LinkedHashMap<>();
        try {
            if (Files.exists(Paths.get(MARKER))) {
                result.put("exists", true);
                result.put("content", new String(Files.readAllBytes(Paths.get(MARKER)), StandardCharsets.UTF_8));
                return result;
            }
        } catch (Exception e) {
            result.put("error", e.toString());
        }
        result.put("exists", false);
        return result;
    }
}
