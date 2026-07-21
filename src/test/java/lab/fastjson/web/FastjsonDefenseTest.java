package lab.fastjson.web;

import com.alibaba.fastjson.JSONException;
import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.parser.Feature;
import com.alibaba.fastjson.parser.ParserConfig;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FastjsonDefenseTest {
    private static final String MARKER = "/tmp/fastjson-rce-marker.txt";
    private static final String PAYLOAD =
            "{\"@type\":\"lab.fastjson.vuln.DemoRceGadget\",\"markerPath\":\"/tmp/fastjson-rce-marker.txt\"}";

    @Test
    void safeModeBlocksAutoTypeBeforeSetterSideEffects() throws Exception {
        Files.deleteIfExists(Paths.get(MARKER));
        ParserConfig config = new ParserConfig();
        config.setAutoTypeSupport(true);
        config.addAccept("lab.fastjson.");
        config.setSafeMode(true);

        assertThrows(JSONException.class, () -> JSON.parseObject(PAYLOAD, Object.class, config));
        assertFalse(Files.exists(Paths.get(MARKER)));
    }

    @Test
    void ignoreAutoTypeTreatsTypeKeyAsData() throws Exception {
        Files.deleteIfExists(Paths.get(MARKER));
        ParserConfig config = new ParserConfig();
        config.setAutoTypeSupport(true);
        config.addAccept("lab.fastjson.");

        JSON.parseObject(PAYLOAD, Object.class, config, Feature.IgnoreAutoType);

        assertFalse(Files.exists(Paths.get(MARKER)));
    }
}
